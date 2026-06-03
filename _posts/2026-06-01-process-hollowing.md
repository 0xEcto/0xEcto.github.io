---
layout: post
title: Process Hollowing
subtitle: My personal research notes for the Process Hollowing technique
tags: [malware development]
---

## Introduction

Per the [MITRE technique page for process hollowing](https://attack.mitre.org/techniques/T1055/012/), "*Process hollowing is commonly performed by creating a process in a suspended state then unmapping/hollowing its memory, which can then be replaced with malicious code. A victim process can be created with native Windows API calls such as `CreateProcess`, which includes a flag to suspend the processes primary thread. At this point the process can be unmapped using APIs calls such as `ZwUnmapViewOfSection` or `NtUnmapViewOfSection` before being written to, realigned to the injected code, and resumed via `VirtualAllocEx`, `WriteProcessMemory`, `SetThreadContext`, then `ResumeThread` respectively.*"

To understand the concept of "unmapping" memory, it is important to understand the "mapping" part first. When Windows starts a process, it doesn't copy the executable contents into RAM, instead it **maps** the executable's image into the process's virtual address space (a list of addresses a process is allowed to use). The kernel creates a "section object" backed by the executable file and associates regions of the process's address space with it. So the legitimate code sits in memory as a **mapped view** of that image. So essentially:

1. Process is created
2. The kernel creates the section object which is a small record stored in protected RAM that only the kernel can access. This record links to the executable file on disk but does not contain the program's code. Its job is to mark the file as ready to be used by a process's memory and to track information about it, such as how the file is divided into page-sized chunks for loading.
3. The kernel builds the process's page table which is a list that also lives in protected RAM only the kernel can access. When the process is created, it's given its own private address space which is a range of memory addresses that belong to that one process alone (think of them as numbered slots, from 0 up to some very large number). That range is divided into pages: fixed-size chunks, where the first 4 KB of addresses is page 0, the next 4 KB is page 1, and so on. The page table has one row per page. Each row records which exact part of the executable that page points to, and whether that data is currently in RAM or not. 

"Unmapping" is simply tearing that association down by removing the legitimate executable's image from the process's address space. After it's done, the process still exists - its name and PID still point to the original process - but the actual code that's supposed to run is gone; hence why this technique is called "hollowing": the outer shell of a legitimate-looking process is kept but the insides are emptied, leaving a husk that is then filled with malicious code. That's the purpose of the `ZwUnmapViewOfSection`/`NtUnmapViewOfSection` APIs: they release the view of the section (the original mapped image) from the suspended target so that malicious code can be placed there.

