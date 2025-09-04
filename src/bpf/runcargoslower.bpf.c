#define MSG_SIZE 128

// Include the vmlinux.h header for kernel structures and definitions
#include "vmlinux.h"
#include "runcargoslower.h"

// Include the BPF-specific functions
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

struct event _event = {0};

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __type(key, u32);
    __type(value, u32);
} events SEC(".maps");


// Tracepoint for the sys_enter_unlinkat syscall
SEC("tracepoint/sched/sched_process_exec")
int move_cargo(struct trace_event_raw_sched_process_exec* ctx) {
    char comm[TASK_COMM_LEN];

    // Get the current command name (process name)
    bpf_get_current_comm(&comm, sizeof(comm));

    if (__builtin_memcmp(comm, "cargo", 5) == 0) {
        struct event event = {};
        event.pid = bpf_get_current_pid_tgid() >> 32;

        bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    }

    return 0;
}

// Define the license for the eBPF program
char _license[] SEC("license") = "GPL";
