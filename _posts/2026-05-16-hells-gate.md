---
layout: post
title: Hell's Gate
subtitle: In depth research notes for the Hell's Gate technique
tags: [malware development]
---

Hell's Gate is a technique that's relatively old with the first commit on the [github repository](https://github.com/am0nsec/HellsGate) being from June 2020. However, within several courses across Red Teaming and Malware Development, I have seen this technique mentioned several times along with its newer variants such as Halo's Gate and Tartarus' Gate which builds off this technique. Beacause of this, I really wanted to learn how Hell's Gate works under the hood and the theory behind it.

## Intro - Before Hell's Gate

Previous to Hell's Gate, according to the PDF in the GitHub link above, one of the more popular methods of dynamic and static analysis evasion was parsing the Export Address Table (EAT) to dynamically resolve needed Windows API functions, which I have a [separate blog post](..\2024-07-28-shellcoding-rev-shell-from-c/) that covers how to do that in depth, but the high level steps are:

1. Get the address of the Process Envrionment Block (PEB)
2. Parse the PEB structures, get the address of `kernel32.dll`
3. Parse structures within `kernel32.dll` get to the `PIMAGE_EXPORT_DIRECTORY` structure
4. calculate absolute address of needed WinAPI function

Once you get to step 3, step 4 calculation example is shown below to illustrate it in an easy to read manner:

```
IMAGE_EXPORT_DIRECTORY:
AddressOfFunctions -----> Function Table (EAT)
                         [0] → RVA to function0
                         [1] → RVA to function1  
                         [2] → RVA to function2 (FuncA)
                         [3] → RVA to function3 (FuncC)

AddressOfNames ---------> Name Table
                         [0] → "FuncA"
                         [1] → "FuncB"
                         [2] → "FuncC"

AddressOfNameOrdinals --> Ordinal Table
                         [0] → 2
                         [1] → 0
                         [2] → 3
```

1. Search Name Table, find "FuncB" at index 1
2. Look up `Ordinal[1]` = 0
3. Get function RVA from `Functions[0]`
4. Add Module base to get absolute address

Essentially, by dynamically resolving Windows APIs using the above technique, it will 'hide' the API usage by not listing it in the IAT since we technically do not call it from the DLL, we calculate the absolute address of the function and execute the function at the address.

While that technique is still used for doing things like creating position independent code (PIC) like in [my previous blog post](..\2024-07-28-shellcoding-rev-shell-from-c\), there was still a need of a way to develop bypasses for hooked Windows API functions in memory to monitor what an executable does, and a way to do that was with direct syscalls which is calling the syscall instruction itself in your own code. This involves setting up the registers, loading the syscall number, and executing the syscall from within your executable's memory space. A popular implementation of using syscalls was with "SysWhispers" which is a python tool that automatically generates the assembly stubs and header files needed to make direct syscalls. However, a limitation with using SysWhispers was that the syscall numbers would have to be hard coded in and with every new Windows versions, the syscall numbers can change making it tedious to continously find all updated syscall numbers and implementing it within code. Hell's Gate takes this further by making the resolution dynamic rather than static which makes it far more resilient across different Windows versions.

## Hell's Gate