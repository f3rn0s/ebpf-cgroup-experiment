# eBPF Example

Based on https://github.com/libbpf/libbpf-rs/tree/master/examples/runqslower

Tracks down cargo, adds it to a cgroup.

Then we can make that cgroup cap CPU:

```
sudo mkdir -p /sys/fs/cgroup/cargo
echo "80000 100000" | sudo tee /sys/fs/cgroup/cargo/cpu.max
```
