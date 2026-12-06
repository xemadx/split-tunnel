package main

import (
	"os"
	"runtime"
	"strconv"
	"strings"
)

// Capacity summarizes host resources and recommended concurrency limits.
type Capacity struct {
	CPUs      int   `json:"CPUs"`
	MemoryMiB int64 `json:"MemoryMiB"`
	FileLimit int64 `json:"FileLimit"`
	Streams   int   `json:"Streams"`
	Sockets   int   `json:"Sockets"`
	Pools     int   `json:"Pools"`
}

func readPositiveInt64File(path string) (int64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	txt := strings.TrimSpace(string(b))
	if txt == "" || txt == "max" {
		return 0, false
	}
	v, err := strconv.ParseInt(txt, 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

func readMemTotalMiB() int64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseInt(fields[1], 10, 64)
				if err == nil && kb > 0 {
					return kb / 1024
				}
			}
		}
	}
	return 0
}

func readCgroupMemLimitMiB() int64 {
	for _, p := range []string{
		"/sys/fs/cgroup/memory.max",
		"/sys/fs/cgroup/memory/memory.limit_in_bytes",
	} {
		if v, ok := readPositiveInt64File(p); ok && v < (1<<50) {
			return v / (1024 * 1024)
		}
	}
	if cg, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		for _, line := range strings.Split(string(cg), "\n") {
			parts := strings.SplitN(line, ":", 3)
			if len(parts) == 3 {
				rel := strings.TrimPrefix(strings.TrimSpace(parts[2]), "/")
				if rel != "" {
					p := "/sys/fs/cgroup/" + rel + "/memory.max"
					if v, ok := readPositiveInt64File(p); ok && v < (1<<50) {
						return v / (1024 * 1024)
					}
				}
			}
		}
	}
	return 0
}

func readMaxOpenFiles() int64 {
	b, err := os.ReadFile("/proc/self/limits")
	if err != nil {
		return 65536
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "Max open files") {
			fields := strings.Fields(strings.TrimPrefix(line, "Max open files"))
			if len(fields) >= 1 {
				if v, err := strconv.ParseInt(fields[0], 10, 64); err == nil && v > 0 {
					return v
				}
			}
		}
	}
	return 65536
}

// measureCapacity computes host CPU, memory, file descriptor limits, and H2 pool count.
func measureCapacity(configuredMaxStreams int) Capacity {
	cpus := runtime.GOMAXPROCS(0)
	if cpus < 1 {
		cpus = 1
	}
	memMiB := readMemTotalMiB()
	if cgMiB := readCgroupMemLimitMiB(); cgMiB > 0 && (memMiB == 0 || cgMiB < memMiB) {
		memMiB = cgMiB
	}
	if memMiB == 0 {
		memMiB = 1024
	}
	fdLimit := readMaxOpenFiles()

	pools := cpus
	if pools < 2 {
		pools = 2
	}
	if pools > 32 {
		pools = 32
	}
	sockets := int(fdLimit / 4)
	if sockets < 256 {
		sockets = 256
	}
	streams := configuredMaxStreams
	if streams <= 0 {
		streams = sockets
	}
	return Capacity{
		CPUs:      cpus,
		MemoryMiB: memMiB,
		FileLimit: fdLimit,
		Streams:   streams,
		Sockets:   sockets,
		Pools:     pools,
	}
}
