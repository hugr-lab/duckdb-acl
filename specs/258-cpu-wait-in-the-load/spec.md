# Spec 258: the load report says how long threads wait for a CPU

- **Status**: implemented
- **Date**: 2026-12-27
- **Author**: the owner's decision, the agent

## Summary

The node's load report says which share of the last minute its threads waited for a CPU. An autoscaler adds a node by it.

## Problem

The report says nothing of the CPU, on purpose: duckdb takes every thread it is given, so a node that works reads as full. But on
the runs in Azure the CPU was what the nodes ran out of. The owner: the scaler counts the wait for the CPU, not its use.

## Design

`cpu: {wait_percent}`, a whole percent: `some avg60` of the container's `cpu.pressure` (cgroup v2), the share of the last minute
in which at least one thread was ready to run and had no CPU. The kernel keeps it, a cgroup's CPU limit included. `null` where it is
not kept: no container, cgroup v1, no Linux, a kernel without pressure accounting. The same as
`platform.node_load.cpu_wait_percent`, and as the gauge `acl.container.cpu_wait_percent` where it can be read.

A minute, not ten seconds: a consumer that looks every few seconds then sees no gaps between two statements.

The node acts on nothing here: `admit` does not look at it. How much is too much is the platform's to say.

## Measured

Our Flight door in a container of 4 cores, 4 threads, a table of 20 million rows in memory, 4 s each (a share of those 4 s):

| clients | aggregation: wait, p50 | join: wait, p50 | small query: wait, p50 |
| --- | --- | --- | --- |
| 1 | 0.2%, 0.19 s | 0.2%, 0.06 s | 0.9%, 2.6 ms |
| 4 | 37%, 0.70 s | 33%, 0.23 s | 4%, 2.6 ms |
| 8 | 55%, 1.5 s | 55%, 0.51 s | 22%, 3.3 ms |
| 16 | 50%, 7.0 s | 77%, 1.0 s | 34%, 5.4 ms |

One heavy statement keeps 3.3 to 3.7 cores busy and waits for nothing. The aggregation of 16 clients used 2.8 cores only: something else
than the CPU held it too, so the wait is no measure of how slow a node is, only of a CPU that is short.

With 8 threads on the 4 cores (plain duckdb) one aggregation waits 39% already: a node with more threads than cores needs a higher threshold.

## Enforcement & security

A number of the node's own; it is read where the rest of the report is (`observe`).

## Testing

- `test/cpp/test_acl_container_memory.cpp`: the kernel's line, none of it, a broken one.
- `test/sql/acl_node_load_memory.test`, `test/sql/platform_views.test`: the report's key and the view's column.

## Alternatives considered

- **The CPU's use**: full with one statement.
- **The length of duckdb's own task queue**: duckdb does not say it, and the kernel's number grew with every load measured.
