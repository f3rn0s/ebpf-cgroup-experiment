use libbpf_rs::skel::OpenSkel;
use libbpf_rs::skel::Skel;
use libbpf_rs::skel::SkelBuilder;
use libbpf_rs::PerfBufferBuilder;
use plain::Plain;
use std::fs::OpenOptions;
use std::io::Write;
use std::mem::MaybeUninit;
use std::sync::Arc;

mod runcargoslower {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/bpf/runcargoslower.skel.rs"
    ));
}

#[repr(C)]
struct Event {
    pid: u32,
}

unsafe impl Plain for runcargoslower::types::event {}

fn handle_event(_cpu: i32, data: &[u8]) {
    // Safety: the BPF program guarantees the data is an Event struct
    let mut event = runcargoslower::types::event::default();
    plain::copy_from_bytes(&mut event, data).expect("Data buffer was too short");

    // Append PID to cgroup.procs
    if let Ok(mut file) = OpenOptions::new()
        .write(true)
        .append(true)
        .open("/sys/fs/cgroup/cargo/cgroup.procs")
    {
        let _ = writeln!(file, "{}", event.pid);
    }
}

fn main() -> anyhow::Result<()> {
    // Load BPF object file (compiled from the kernel program)
    let mut skel_builder = crate::runcargoslower::RuncargoslowerSkelBuilder::default();

    let mut open_object = MaybeUninit::uninit();
    let mut open_skel = skel_builder.open(&mut open_object)?;

    let mut skel = open_skel.load()?;
    skel.attach()?;

    let perf = PerfBufferBuilder::new(&skel.maps.events)
        .sample_cb(handle_event)
        .build()?;

    println!("Listening for cargo exec events...");
    loop {
        perf.poll(std::time::Duration::from_millis(100))?;
    }
}
