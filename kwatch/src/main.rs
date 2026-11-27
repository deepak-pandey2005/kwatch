use aya::{maps::RingBuf, programs::TracePoint};
use kwatch_common::ProcessEvent;
use log::debug;
use tokio::{io::unix::AsyncFd, signal};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    // Bump the memlock rlimit. This is needed for older kernels that don't use the
    // new memcg based accounting, see https://lwn.net/Articles/837122/
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime. This approach is recommended for most real-world use cases. If you would
    // like to specify the eBPF program at runtime rather than at compile-time, you can
    // reach for `Bpf::load_file` instead.
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/kwatch"
    )))?;

    let program: &mut TracePoint = ebpf.program_mut("kwatch").unwrap().try_into()?;
    program.load()?;
    program.attach("sched", "sched_process_exec")?;

    let ring_buf = RingBuf::try_from(ebpf.take_map("EVENTS").unwrap())?;
    let mut async_fd =
        unsafe { AsyncFd::register_with_interest(ring_buf, tokio::io::Interest::READABLE) }?;

    tokio::spawn(async move {
        loop {
            let mut guard = async_fd.readable_mut().await.unwrap();
            let rb = guard.get_inner_mut();
            while let Some(item) = rb.next() {
                let event = unsafe { &*(item.as_ptr() as *const ProcessEvent) };

                let comm_end = event
                    .comm
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(event.comm.len());
                let comm = String::from_utf8_lossy(&event.comm[..comm_end]);
                println!(
                    "[{}] pid={} uid={} comm={}",
                    event.timestamp_ns, event.pid, event.uid, comm
                );
            }
            guard.clear_ready();
        }
    });

    println!("Watching process executions... press Ctrl-C to exit.");
    let ctrl_c = signal::ctrl_c();

    ctrl_c.await?;
    println!("Exiting...");

    Ok(())
}
