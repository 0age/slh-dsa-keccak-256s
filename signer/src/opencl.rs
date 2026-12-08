//! The bulk hashing on an OpenCL device, with the kernels of
//! kernels/slh_dsa_keccak.cl, and on the CPU cores at the same time.
//!
//! What a signature needs depends only on its digest: the 8 XMSS trees on the
//! path and the 22 FORS trees are all named by it. So the work is one line,
//! the 2,048 XMSS leaves and then the 22 FORS trees, cut in two:
//!
//!   device: the WOTS+ chains of leaves 0..l, then FORS trees 0..s
//!   CPU:    leaves l..2048, FORS trees s..22, and the last hash call of
//!           the device's leaves, from its chain ends
//!
//! with s = 0 unless l = 2048. The cut starts with everything on the device
//! and follows the machine: it tries a step toward whichever side finished
//! clearly first, and takes the step back if the next signature was slower
//! for it. It changes how long signing takes, never what is signed, and it is
//! steered by nothing secret.
//!
//! `Signer` runs its second computation of what gets signed on the same CPU
//! threads at the same time (`Backend::cpu_pool`), which is why the device is
//! given everything to start with. That computation is a whole pass on the
//! CPU, so signing with a device takes at least as long as it does.
//!
//! The CPU side runs on its own thread pool, one thread short of the
//! machine's cores: the OpenCL driver feeds the device from a thread of this
//! process, and with every core hashing the device starves.
//!
//! SK.seed is on the device only while a call runs: it is written to the
//! `keys` buffer at the start and overwritten with zeros at the end, on the
//! error path too. The device's own copies (registers, driver staging) are
//! outside this program's control.

use std::sync::Arc;
use std::time::{Duration, Instant};

use ocl::enums::{DeviceInfo, DeviceInfoResult};
use ocl::flags::{DeviceType, MemFlags};
use ocl::prm::Uint;
use ocl::{Buffer, Context, Device, Kernel, OclPrm, Platform, Program, Queue};
use rayon::{ThreadPool, ThreadPoolBuilder};
use zeroize::Zeroize;

use crate::backend::{self, Backend};
use crate::keccak;
use crate::scheme::{Hash, Material, Selection, FORS_HEIGHT, FORS_TREES, LAYERS, TREE_LEAVES, WOTS_CHAINS};
use crate::Error;

const SOURCE: &str = include_str!("kernels/slh_dsa_keccak.cl");

/// Lanes of chain ends per XMSS leaf: 67 values of 4 lanes.
const LEAF_END_LANES: usize = 4 * WOTS_CHAINS;

/// The XMSS leaves of one signature: 256 in each of 8 trees.
const SIGNATURE_LEAVES: usize = LAYERS * TREE_LEAVES;

/// How many leaves one step of the cut moves: about the work of a FORS tree.
const LEAF_STEP: usize = 32;

/// A step is tried only when one side finished this much before the other.
const SPLIT_MARGIN: Duration = Duration::from_micros(150);

/// After a step is taken back, the cut stays put for this many signatures.
const SPLIT_HOLD: u32 = 32;

/// Where the nodes of height `z` start in a FORS key pair's nodes buffer.
const fn fors_level_start(z: usize) -> usize {
    FORS_TREES * (32768 - (32768 >> z))
}

/// How a signature's work is divided between the device and the CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Split {
    /// Follow the machine, one step per signature.
    Adaptive,
    /// The device always runs the chains of this many of the 2,048 XMSS
    /// leaves (an even number) and builds this many of the 22 FORS trees.
    Fixed { xmss_leaves: usize, fors_trees: usize },
}

pub struct OpenCl {
    name: String,
    /// The CPU side's threads.
    pool: Arc<ThreadPool>,
    queue: Queue,
    keys: Buffer<u64>,
    trees: Buffer<u64>,
    ends: Buffer<u64>,
    fors: Buffer<u64>,
    path_indices: Buffer<u32>,
    paths: Buffer<u64>,
    wots_chains: Kernel,
    fors_leaves: Kernel,
    fors_level: Kernel,
    gather: Kernel,
    /// The chain ends of the last call, kept to save the allocation. They
    /// are public values: the inputs of the leaves' last hash call.
    host_ends: Vec<u64>,
    /// Of a signature's 2,048 XMSS leaves, how many have their chains run on
    /// the device. The CPU makes the rest.
    device_leaves: usize,
    /// FORS trees the device builds. The CPU builds the rest.
    device_fors_trees: usize,
    adaptive: bool,
    /// A step being tried: its direction, and how long the signature before
    /// it took.
    trial: Option<(bool, Duration)>,
    /// Signatures left before another step is tried.
    hold: u32,
}

/// Every OpenCL device on the machine, in the order `OpenCl::new` numbers them.
pub fn devices() -> Vec<(Platform, Device, String)> {
    let mut found = Vec::new();
    for platform in Platform::list() {
        for device in Device::list_all(platform).unwrap_or_default() {
            let name = device.name().unwrap_or_else(|_| "unnamed device".into());
            found.push((platform, device, name));
        }
    }
    found
}

fn is_gpu(device: &Device) -> bool {
    matches!(device.info(DeviceInfo::Type), Ok(DeviceInfoResult::Type(kind)) if kind.contains(DeviceType::GPU))
}

fn buffer<T: OclPrm>(queue: &Queue, len: usize) -> Result<Buffer<T>, Error> {
    Ok(Buffer::builder()
        .queue(queue.clone())
        .flags(MemFlags::new().read_write())
        .len(len)
        .build()?)
}

fn panicked<T>(_: T) -> Error {
    Error::OpenCl("a CPU thread of the signer panicked".into())
}

impl OpenCl {
    /// Opens device `index` of `devices()`, or with `None` the first GPU, or
    /// failing that the first device of any kind.
    pub fn new(index: Option<usize>, split: Split) -> Result<Self, Error> {
        let all = devices();
        let (platform, device, name) = match index {
            Some(index) => all
                .get(index)
                .cloned()
                .ok_or_else(|| Error::OpenCl(format!("there is no OpenCL device {index}")))?,
            None => all
                .iter()
                .find(|(_, device, _)| is_gpu(device))
                .or(all.first())
                .cloned()
                .ok_or_else(|| Error::OpenCl("this machine has no OpenCL device".into()))?,
        };
        let (device_leaves, device_fors_trees, adaptive) = match split {
            // Everything: `Signer` keeps the CPU busy with the second
            // computation for as long as the device takes over all of the first.
            Split::Adaptive => (SIGNATURE_LEAVES, FORS_TREES, true),
            Split::Fixed {
                xmss_leaves,
                fors_trees,
            } => {
                if xmss_leaves > SIGNATURE_LEAVES || xmss_leaves % 2 != 0 || fors_trees > FORS_TREES {
                    return Err(Error::OpenCl(format!(
                        "a split is an even number of the {SIGNATURE_LEAVES} XMSS leaves and some of the {FORS_TREES} FORS trees"
                    )));
                }
                (xmss_leaves, fors_trees, false)
            }
        };

        let threads = std::thread::available_parallelism().map_or(1, |cores| cores.get().saturating_sub(1).max(1));
        let pool = ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .map_err(|error| Error::OpenCl(format!("the CPU thread pool did not start: {error}")))?;

        let context = Context::builder().platform(platform).devices(device).build()?;
        let queue = Queue::new(&context, device, None)?;
        let program = Program::builder().devices(device).src(SOURCE).build(&context)?;

        let keys = buffer::<u64>(&queue, 8)?;
        let trees = buffer::<u64>(&queue, 2 * LAYERS)?;
        let ends = buffer::<u64>(&queue, SIGNATURE_LEAVES * LEAF_END_LANES)?;
        let fors = buffer::<u64>(&queue, 2)?;
        let nodes = buffer::<u64>(&queue, 4 * fors_level_start(FORS_HEIGHT + 1))?;
        let path_indices = buffer::<u32>(&queue, FORS_TREES * FORS_HEIGHT)?;
        let paths = buffer::<u64>(&queue, 4 * FORS_TREES * FORS_HEIGHT)?;

        let kernel = |name: &str| {
            let mut builder = Kernel::builder();
            builder.program(&program).name(name).queue(queue.clone());
            builder
        };
        let wots_chains = kernel("wots_chains").arg(&keys).arg(&trees).arg(&ends).build()?;
        let fors_leaves = kernel("fors_leaves").arg(&keys).arg(&fors).arg(&nodes).build()?;
        let fors_level = kernel("fors_level")
            .arg(&keys)
            .arg(&fors)
            .arg(&nodes)
            .arg(Uint::new(1))
            .build()?;
        let gather = kernel("gather").arg(&nodes).arg(&path_indices).arg(&paths).build()?;

        Ok(Self {
            name,
            pool: Arc::new(pool),
            queue,
            keys,
            trees,
            ends,
            fors,
            path_indices,
            paths,
            wots_chains,
            fors_leaves,
            fors_level,
            gather,
            host_ends: Vec::new(),
            device_leaves,
            device_fors_trees,
            adaptive,
            trial: None,
            hold: 0,
        })
    }

    /// The device's share of the next signature: XMSS leaves of 2,048 and
    /// FORS trees of 22.
    pub fn device_share(&self) -> (usize, usize) {
        (self.device_leaves, self.device_fors_trees)
    }

    /// Moves the cut one step: more to the device, or more to the CPU.
    fn step(&mut self, toward_device: bool) {
        if toward_device {
            if self.device_leaves < SIGNATURE_LEAVES {
                self.device_leaves = (self.device_leaves + LEAF_STEP).min(SIGNATURE_LEAVES);
            } else {
                self.device_fors_trees = (self.device_fors_trees + 1).min(FORS_TREES);
            }
        } else if self.device_fors_trees > 0 {
            self.device_fors_trees -= 1;
        } else {
            self.device_leaves = self.device_leaves.saturating_sub(LEAF_STEP);
        }
    }

    /// Adjusts the cut after a signature that took `elapsed`, in which the
    /// device finished at `device_done` and the CPU at `cpu_done`.
    fn adapt(&mut self, elapsed: Duration, device_done: Instant, cpu_done: Instant) {
        if let Some((toward_device, before)) = self.trial.take() {
            if elapsed > before {
                self.step(!toward_device);
                self.hold = SPLIT_HOLD;
            }
            return;
        }
        if self.hold > 0 {
            self.hold -= 1;
            return;
        }
        let toward_device = if device_done + SPLIT_MARGIN < cpu_done {
            true
        } else if cpu_done + SPLIT_MARGIN < device_done {
            false
        } else {
            return;
        };
        let share = self.device_share();
        self.step(toward_device);
        if self.device_share() != share {
            self.trial = Some((toward_device, elapsed));
        }
    }

    /// Runs `work` with the seeds on the device, and takes SK.seed off it
    /// again whether or not `work` succeeded.
    fn with_keys<T>(
        &mut self,
        secret_seed: &Hash,
        public_seed: &Hash,
        work: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut lanes = [0u64; 8];
        lanes[..4].copy_from_slice(&keccak::lanes(public_seed));
        lanes[4..].copy_from_slice(&keccak::lanes(secret_seed));
        let written = self.keys.write(&lanes[..]).enq();
        lanes.zeroize();
        let result = written.map_err(Error::from).and_then(|()| work(self));
        // A blocking write: it returns after everything queued before it ran.
        let cleared = self.keys.write(&[0u64; 8][..]).enq();
        let value = result?;
        cleared?;
        Ok(value)
    }

    /// Runs the chains of the first `leaves` leaves of `trees` (at most 8
    /// trees) and copies their ends to `host_ends`.
    fn chain_ends(&mut self, host_ends: &mut Vec<u64>, trees: &[(u32, u64)], leaves: usize) -> Result<(), Error> {
        assert!(trees.len() <= LAYERS && leaves <= trees.len() * TREE_LEAVES);
        host_ends.resize(leaves * LEAF_END_LANES, 0);
        if leaves == 0 {
            return Ok(());
        }
        let encoded: Vec<u64> = trees.iter().flat_map(|(layer, tree)| [*layer as u64, *tree]).collect();
        self.trees.write(&encoded[..]).enq()?;
        // The kernel reads and writes only the buffers it is given.
        unsafe {
            self.wots_chains.cmd().global_work_size(leaves * WOTS_CHAINS).enq()?;
        }
        self.ends.read(&mut host_ends[..]).enq()?;
        Ok(())
    }

    /// Starts FORS trees 0..`count` of the selected key pair, heights 0 to 13
    /// (the roots are not part of a signature), and the copy of their
    /// authentication paths out of them, and returns without waiting.
    fn start_fors_paths(&mut self, selection: &Selection, count: usize) -> Result<(), Error> {
        if count == 0 {
            return Ok(());
        }
        self.fors.write(&[selection.tree, selection.leaf as u64][..]).enq()?;
        let mut indices = Vec::with_capacity(count * FORS_HEIGHT);
        for (tree, leaf) in selection.fors_indices[..count].iter().enumerate() {
            for height in 0..FORS_HEIGHT {
                let sibling = (tree << (FORS_HEIGHT - height)) + ((*leaf as usize >> height) ^ 1);
                indices.push((fors_level_start(height) + sibling) as u32);
            }
        }
        self.path_indices.write(&indices[..]).enq()?;
        let leaves = count << FORS_HEIGHT;
        // The kernels read and write only the buffers they are given, and a
        // level reads only the level below the one it writes.
        unsafe {
            self.fors_leaves.cmd().global_work_size(leaves).enq()?;
            for height in 1..FORS_HEIGHT {
                self.fors_level.set_arg(3, Uint::new(height as u32))?;
                self.fors_level.cmd().global_work_size(leaves >> height).enq()?;
            }
            self.gather.cmd().global_work_size(indices.len()).enq()?;
        }
        self.queue.flush()?;
        Ok(())
    }

    fn finish_fors_paths(&mut self, count: usize) -> Result<Vec<Hash>, Error> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let mut lanes = vec![0u64; 4 * count * FORS_HEIGHT];
        self.paths.read(&mut lanes[..]).enq()?;
        Ok(lanes.chunks_exact(4).map(keccak::bytes).collect())
    }
}

impl Backend for OpenCl {
    fn name(&self) -> String {
        format!(
            "OpenCL, {}, with {} CPU threads",
            self.name,
            self.pool.current_num_threads()
        )
    }

    fn cpu_pool(&self) -> Option<Arc<ThreadPool>> {
        Some(Arc::clone(&self.pool))
    }

    /// Key generation: one tree. The device's threads are slow one by one,
    /// so a tree this small is cut in half and not by the signing split.
    fn xmss_leaves(
        &mut self,
        secret_seed: &Hash,
        public_seed: &Hash,
        trees: &[(u32, u64)],
    ) -> Result<Vec<Hash>, Error> {
        let total = trees.len() * TREE_LEAVES;
        let on_device = if self.device_leaves == 0 { 0 } else { total / 2 };
        self.with_keys(secret_seed, public_seed, |device| {
            let pool = Arc::clone(&device.pool);
            let mut host_ends = std::mem::take(&mut device.host_ends);
            let result = std::thread::scope(|scope| {
                let cpu_leaves = scope
                    .spawn(|| pool.install(|| backend::xmss_leaves(secret_seed, public_seed, trees, on_device..total)));
                device.chain_ends(&mut host_ends, trees, on_device)?;
                let mut leaves = pool.install(|| backend::xmss_leaves_from_ends(public_seed, trees, &host_ends));
                leaves.extend(cpu_leaves.join().map_err(panicked)?);
                Ok(leaves)
            });
            device.host_ends = host_ends;
            result
        })
    }

    fn material(&mut self, secret_seed: &Hash, public_seed: &Hash, selection: &Selection) -> Result<Material, Error> {
        let trees = selection.path().map(|(layer, tree, _)| (layer, tree));
        let (device_leaves, device_fors_trees) = self.device_share();
        let start = Instant::now();
        self.with_keys(secret_seed, public_seed, |device| {
            let pool = Arc::clone(&device.pool);
            let mut host_ends = std::mem::take(&mut device.host_ends);

            let result = std::thread::scope(|scope| {
                let cpu = scope.spawn(|| {
                    let (paths, leaves) = pool.install(|| {
                        rayon::join(
                            || backend::fors_paths(secret_seed, public_seed, selection, device_fors_trees..FORS_TREES),
                            || backend::xmss_leaves(secret_seed, public_seed, &trees, device_leaves..SIGNATURE_LEAVES),
                        )
                    });
                    (paths, leaves, Instant::now())
                });

                device.chain_ends(&mut host_ends, &trees, device_leaves)?;
                device.start_fors_paths(selection, device_fors_trees)?;
                // These queue behind the CPU's own share in the pool.
                let ended = scope.spawn(|| {
                    let leaves = pool.install(|| backend::xmss_leaves_from_ends(public_seed, &trees, &host_ends));
                    (leaves, Instant::now())
                });
                let mut fors_paths = device.finish_fors_paths(device_fors_trees)?;
                let device_done = Instant::now();

                let (mut xmss_leaves, ended_done) = ended.join().map_err(panicked)?;
                let (cpu_paths, cpu_leaves, cpu_done) = cpu.join().map_err(panicked)?;
                xmss_leaves.extend(cpu_leaves);
                fors_paths.extend(cpu_paths);
                Ok::<_, Error>((
                    Material {
                        xmss_leaves,
                        fors_paths,
                    },
                    device_done,
                    cpu_done.max(ended_done),
                ))
            });
            device.host_ends = host_ends;
            let (material, device_done, cpu_done) = result?;

            if device.adaptive {
                device.adapt(start.elapsed(), device_done, cpu_done);
            }
            Ok(material)
        })
    }
}

impl Drop for OpenCl {
    fn drop(&mut self) {
        // `with_keys` already cleared the seeds; this covers a panic inside it.
        let _ = self.keys.write(&[0u64; 8][..]).enq();
        let _ = self.queue.finish();
    }
}
