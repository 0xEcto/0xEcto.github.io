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

Here are the high level steps for this technique:

1. Access the Process Environment Block (PEB)
2. Walk through the the PEB structures to find the base address of `ntdll.dll`
3. Using the base address of `ntdll.dll`, parse its PE headers to reach the Export Address Table (EAT)
4. Find the target function and save the address of the function
5. Look for the `mov eax` opcode (`0xb8`) at offset 3, the two bytes after are the syscall number
6. Execute the syscall using your own assembly stub


> Note: Specifics for parsing the Windows internal structures for the PEB and PE file are described in the [creating PIC code blog post](..\2024-07-28-shellcoding-rev-shell-from-c\). I won't go over the specifics in here

The following is C code, `Hells-Gate.c` gets the address of `ntdll.dll`:

```c
#include <stdio.h>
#include <windows.h>
#include <string.h>
#include "peb_structs.h"

#define TO_LOWER(c) (((c) >= L'A' && (c) <= L'Z') ? (c) + 32 : (c))

inline LPVOID get_module_by_name(wchar_t* module_name);


int main(void)
{
    printf("Hello world!\n");
    LPVOID ntdll_address = get_module_by_name(L"ntdll.dll");
    
    printf("Address of ntdll.dll: 0x%p\n", ntdll_address);
    getchar();
    return 0;
}

inline LPVOID get_module_by_name(wchar_t* module_name)
{
    // wprintf( L"[*] Finding address of module: %ls\n", module_name );
    //
    // Access the PEB from GS register offset x60
    // 
    PPEB peb = NULL;
    peb = (PPEB)__readgsqword(0x60);

    //
    // Get the Ldr to find the module list
    // 
    // printf( "[*] Found address of peb->Ldr: %p\n", peb->Ldr );
    PPEB_LDR_DATA ldr = peb->Ldr;
    LIST_ENTRY module_list = ldr->InLoadOrderModuleList;

    PLDR_DATA_TABLE_ENTRY front_link = *((PLDR_DATA_TABLE_ENTRY*)(&module_list));
    PLDR_DATA_TABLE_ENTRY current_link = front_link;

    LPVOID return_module = NULL;

    // 
    // Go through the doubly linked list
    // 
    wchar_t current_module[1032];

    while (current_link != NULL && current_link->DllBase != NULL)
    {
        USHORT buffer_len = current_link->BaseDllName.Length / sizeof(WCHAR);
        USHORT i = 0;

        //
        // Reset the current_module string
        //
        for (i = 0; i < 1032; i++)
        {
            current_module[i] = '\0';
        }

        // printf( "[*] Found BaseDllName: " );

        for (i = 0; i < buffer_len; i++)
        {
            current_module[i] = TO_LOWER(current_link->BaseDllName.Buffer[i]);
        }

        // wprintf( L"current_module: %ls\n", current_module );

        for (i = 0; i < buffer_len && module_name[i] != '\0'; i++)
        {
            if (TO_LOWER(current_link->BaseDllName.Buffer[i]) != module_name[i])
            {
                break;
            }

            //
            // If i == buffer_len - 1 and hasn't broken out of the loop - it's the module we're looking for!
            // 
            if (i == buffer_len - 1)
            {
                // printf("[*] Found a matching module name!\n");
                return_module = current_link->DllBase;
                return return_module;
            }
        }

        //
        // Check to make sure the next does not equal NULL
        // Might be redundant with while loop condition...
        //
        if ((PLDR_DATA_TABLE_ENTRY)current_link->InLoadOrderLinks.Flink == NULL)
        {
            break;
        }

        //
        // Go to next item on the linked list
        // 
        current_link = (PLDR_DATA_TABLE_ENTRY)current_link->InLoadOrderLinks.Flink;
    }

    // printf( "[+] Error?\n" );
    return return_module;
}
```

Corresponding `peb_structs.h` file:

```c
typedef struct _UNICODE_STRING
{
    // From Microsoft Docs
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING, * PUNICODE_STRING;



typedef struct _LDR_DATA_TABLE_ENTRY
{
    // From Project Vergilius
    struct _LIST_ENTRY InLoadOrderLinks;                                    //0x0
    struct _LIST_ENTRY InMemoryOrderLinks;                                  //0x10
    struct _LIST_ENTRY InInitializationOrderLinks;                          //0x20
    VOID* DllBase;                                                          //0x30
    VOID* EntryPoint;                                                       //0x38
    ULONG SizeOfImage;                                                      //0x40
    struct _UNICODE_STRING FullDllName;                                     //0x48
    struct _UNICODE_STRING BaseDllName;                                     //0x58
} LDR_DATA_TABLE_ENTRY, * PLDR_DATA_TABLE_ENTRY;



typedef struct _PEB_LDR_DATA
{
    // From Project Vergilius
    ULONG Length;                                                           //0x0
    UCHAR Initialized;                                                      //0x4
    VOID* SsHandle;                                                         //0x8
    struct _LIST_ENTRY InLoadOrderModuleList;                               //0x10
    struct _LIST_ENTRY InMemoryOrderModuleList;                             //0x20
    struct _LIST_ENTRY InInitializationOrderModuleList;                     //0x30
    VOID* EntryInProgress;                                                  //0x40
    UCHAR ShutdownInProgress;                                               //0x48
    VOID* ShutdownThreadId;                                                 //0x50
} PEB_LDR_DATA, * PPEB_LDR_DATA;



typedef struct _PEB
{
    // From Project Vergilius
    UCHAR InheritedAddressSpace;                                            //0x0
    UCHAR ReadImageFileExecOptions;                                         //0x1
    UCHAR BeingDebugged;                                                    //0x2
    union
    {
        UCHAR BitField;                                                     //0x3
        struct
        {
            UCHAR ImageUsesLargePages : 1;                                    //0x3
            UCHAR IsProtectedProcess : 1;                                     //0x3
            UCHAR IsImageDynamicallyRelocated : 1;                            //0x3
            UCHAR SkipPatchingUser32Forwarders : 1;                           //0x3
            UCHAR IsPackagedProcess : 1;                                      //0x3
            UCHAR IsAppContainer : 1;                                         //0x3
            UCHAR IsProtectedProcessLight : 1;                                //0x3
            UCHAR IsLongPathAwareProcess : 1;                                 //0x3
        };
    };
    UCHAR Padding0[4];                                                      //0x4
    VOID* Mutant;                                                           //0x8
    VOID* ImageBaseAddress;                                                 //0x10
    struct _PEB_LDR_DATA* Ldr;                                              //0x18
    struct _RTL_USER_PROCESS_PARAMETERS* ProcessParameters;                 //0x20
    PVOID Reserved4[3];
}   PEB, * PPEB;
```

Compiling the above within Visual Studio and running the program outputs the address of `ntdll.dll`, this is confirmed correct by using a program like x64dbg, attaching to the process (hence why I have a `getchar()` at the end of the program), and going to View > Modules:

![alt text](..\images\hells-gate-1.png)

The next step would be to find the target function and calculate its absolute address. For this writeup, I've decided to use the function `NtQuerySystemInformation`. I've added functionality to `Hells-Gate.c` to parse the EAT, find the target function, and calculate the base address of that function:

```c
#include <stdio.h>
#include <windows.h>
#include <string.h>
#include "peb_structs.h"

#define TO_LOWER(c) (((c) >= L'A' && (c) <= L'Z') ? (c) + 32 : (c))

inline LPVOID get_module_by_name(wchar_t* module_name);
inline LPVOID get_func_by_name(LPVOID module, char* function_name);


int main(void)
{
    //
    // Get address of ntdll.dll and NtQuerySystemInformation API
    //
    LPVOID ntdll_address = get_module_by_name(L"ntdll.dll");   
    printf("Address of ntdll.dll: 0x%p\n", ntdll_address);
    getchar();


    LPVOID ntQuerySystemInformation_address = get_func_by_name(ntdll_address, "NtQuerySystemInformation");
    printf("Address of NtQuerySystemInformation: 0x%p\n", ntQuerySystemInformation_address);
    getchar();

    return 0;
}

//
// This function gets the base address of the module being searched
// 
inline LPVOID get_module_by_name(wchar_t* module_name)
{
   // ... snip - nothing changed here ...
}

//
// This function gets the function address from the module
// 
inline LPVOID get_func_by_name(LPVOID module, char* function_name)
{
    LPVOID return_address = NULL;

    // printf( "[*] Getting address of function: %s\n", function_name );

    // 
    // Check if magic bytes are correct ("MZ")
    // 
    IMAGE_DOS_HEADER* dos_header = (IMAGE_DOS_HEADER*)module;
    if (dos_header->e_magic != IMAGE_DOS_SIGNATURE)
    {
        return NULL;
    }

    // printf( "[*] Magic bytes are \"MZ\"\n" );

    //
    // Get address of the PE Header (e_lfanew)
    // PE Header contains data directories, which are pointers to important data in the executable, such as the import and export tables
    //
    IMAGE_NT_HEADERS* nt_headers = (IMAGE_NT_HEADERS*)((BYTE*)module + dos_header->e_lfanew);

    // 
    // Get the exports directory - contains functions exported by the module
    // The export directory is in the 0th index of the DataDirectory
    // 
    IMAGE_DATA_DIRECTORY* exports_directory = &(nt_headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]);
    if (exports_directory->VirtualAddress == NULL)
    {
        return NULL;
    }

    // printf( "[*] Found the exports directory\n" );

    //
    // Get the relative virtual address of the export table
    //
    DWORD export_table_rva = exports_directory->VirtualAddress;

    //
    // Calculate the absolute address of the export directory by adding the VirtualAddress to the base address of the module
    //
    IMAGE_EXPORT_DIRECTORY* export_table_aa = (IMAGE_EXPORT_DIRECTORY*)(export_table_rva + (ULONG_PTR)module);
    SIZE_T namesCount = export_table_aa->NumberOfNames;

    //
    // Retrieves the number of function names
    // Also gets RVAs of lists of function addresses, function names, and name ordinals
    // 
    DWORD function_list_rva = export_table_aa->AddressOfFunctions;
    DWORD function_names_rva = export_table_aa->AddressOfNames;
    DWORD ordinal_names_rva = export_table_aa->AddressOfNameOrdinals;

    //
    // Loop through names of functions exported by module
    // Attempts to find function whose name matches the func_name parameter
    // 
    for (SIZE_T i = 0; i < namesCount; i++)
    {
        //
        // Calculate the virtual address of the FUNCTION NAME at the i-th position in the exported names table
        //
        DWORD* name_va = (DWORD*)(function_names_rva + (BYTE*)module + i * sizeof(DWORD));

        //
        // Calculate the virtual address of the ORDINAL NUMBER of the function name at the i-th position in the exported names table
        //
        WORD* index = (WORD*)(ordinal_names_rva + (BYTE*)module + i * sizeof(WORD));

        //
        // Calculate the virtual address of the FUNCTION'S ADDRESS corresponding to the i-th function name in the exported names table
        //
        DWORD* function_address_va = (DWORD*)(function_list_rva + (BYTE*)module + (*index) * sizeof(DWORD));

        //
        // Calculate the function name's (name_va) absolute address
        //
        LPSTR current_name = (LPSTR)(*name_va + (BYTE*)module);

        //
        // Compare the characters and return if function is the module found
        //
        size_t j = 0;
        /*
        printf( "[*] Found function: " );

        for( j = 0; function_name[j] != '\0' && current_name[j] != 0; j++ )
        {
            printf( "%c", current_name[j] );
        }
        printf( "\n" );
        */
        //
        // Compare the target function name to current function name
        // 
        for (j = 0; function_name[j] != '\0' && current_name[j] != 0; j++)
        {
            if (TO_LOWER(function_name[j]) != TO_LOWER(current_name[j]))
            {
                break;
            }

            //
            // If j = the length of both and we haven't broken out of loop, we have a matching function!
            // Return the absoluste address of the function
            //
            if (function_name[j + 1] == '\0' && current_name[j + 1] == 0)
            {
                return_address = (BYTE*)module + (*function_address_va);
                return return_address;
            }
        }
    }

    return return_address;
}
```

Running the output and confirming with x64dbg proves the code is working so far:

![alt text](..\images\hells-gate-2.png)

The next step would be to use that absolute address, and search that region in memory for a specific byte sequence because every Nt function within ntdll follows the same assembly pattern for its syscall stub, being:

```asm
mov r10, rcx    > 4c 8b d1
mov eax, <SSN>  > b8 XX XX 00 00
```

This is how Windows sets up every syscall, first moving the first argument into r10, then loading the syscall number into the eax register. Microsoft built every Nt function this way so the byte pattern is predictable and consistent across all of them, so whatever is after the `mov eax` opcode (`0xb8`), is the syscall that we are looking for. The following function searches that byte address for that specific sequence of bytes and returns the next opcode which is the syscall number. Take note of what we return, we first left shift the high bytes by 8, then *OR* it by the low bytes. This is because of little endian format where the low byte comes first and the high byte comes second. For instance, if the bytes in memory are `b8 32 01 00 00`, the `b8` is the `mov eax` opcode, `32` is the low byte, and `01` is the high byte. The actual syscall number is `0x0132`, not `0x3201`. Here's a visual representation of that reconstruction:

```
high = 0x01
low  = 0x32

high << 8 = 0x0100
0x0100 | 0x32 = 0x0132
```

This gives us the correct syscall number. The following code is finding that byte code pattern and returning the syscall number:

```c
DWORD get_syscall_number(LPVOID function_address)
{
    //
    // Read bytes at function address to find syscall number
    // Expected pattern: mov r10, rcx (4c 8b d1) followed by mov eax, <SSN> (b8 XX XX 00 00)
    //
    BYTE* bytes = (BYTE*)function_address;

    //
    // Verify the expected byte pattern
    // Check for mov r10, rcx (4c 8b d1) and mov eax opcode (b8)
    //
    if (bytes[0] == 0x4c && bytes[1] == 0x8b && bytes[2] == 0xd1 && bytes[3] == 0xb8)
    {
        BYTE low = bytes[4];
        BYTE high = bytes[5];

        // adjust for little endian format
        return (high << 8) | low;
    }

    //
    // Pattern not found - function may be hooked
    //
    return -1;
}
```

Then adding the following in the main function:
```c
    DWORD syscall_number = get_syscall_number(ntQuerySystemInformation_address);
    printf("Syscall number for NtQuerySystemInformation: 0x%lx\n", syscall_number);
    getchar();
```

This should find and output the correct syscall number, given that the function is not hooked! Confirmed by checking the program's result with x64dbg

![alt text](..\images\hells-gate-3.png)

Now that we have the syscall number dynamically resolved, the final step is to actually execute the syscall using our own assembly stub. This is the purpose of Hell's Gate as we're bypassing any hooked functionality by executing the syscall instruction directly from our own code. The following is a MASM assembly file, syscall.asm, that contains two functions: HellsGate and HellDescent. HellsGate stores the syscall number we extracted into a global variable, and HellDescent sets up the registers and executes the syscall instruction directly:

```asm
.data
    wSystemCall DWORD 0h

.code
    HellsGate PROC
        mov wSystemCall, 0h
        mov wSystemCall, ecx
        ret
    HellsGate ENDP

    HellDescent PROC
        mov r10, rcx
        mov eax, wSystemCall
        syscall
        ret
    HellDescent ENDP
end
```

To use this in our C code, we declare both functions as external and define a SYSTEM_BASIC_INFORMATION struct so we can parse the results of our NtQuerySystemInformation syscall:

```c
extern void HellsGate(DWORD syscall_number);
extern NTSTATUS HellDescent(ULONG SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength);

typedef struct _SYSTEM_BASIC_INFORMATION {
    ULONG Reserved;
    ULONG TimerResolution;
    ULONG PageSize;
    ULONG NumberOfPhysicalPages;
    ULONG LowestPhysicalPageNumber;
    ULONG HighestPhysicalPageNumber;
    ULONG AllocationGranularity;
    ULONG_PTR MinimumUserModeAddress;
    ULONG_PTR MaximumUserModeAddress;
    KAFFINITY ActiveProcessorsAffinityMask;
    CCHAR NumberOfProcessors;
} SYSTEM_BASIC_INFORMATION;
```

Then in our main function, we call HellsGate with the extracted syscall number and HellDescent with NtQuerySystemInformation's parameters. If the syscall succeeds, we parse the buffer and print the system information to confirm it worked:

```c
    SYSTEM_BASIC_INFORMATION info = { 0 };
    ULONG returnLength = 0;
    ULONG infoSize = sizeof(SYSTEM_BASIC_INFORMATION);

    HellsGate(syscall_number);
    NTSTATUS status = HellDescent(
        0,              // SystemBasicInformation
        &info,          // buffer to receive data
        infoSize,       // size of buffer
        &returnLength   // bytes written
    );

    if (0 == status)
    {
        printf("Syscall executed successfully!\n");
        printf("Number of Processors: %d\n", info.NumberOfProcessors);
        printf("Page Size: %lu\n", info.PageSize);
        printf("Allocation Granularity: %lu\n", info.AllocationGranularity);
    }
    else
    {
        printf("Syscall failed with status: 0x%lx\n", status);
    }
```

*Note: To compile the assembly file in Visual Studio, you need to enable MASM by right clicking your project > Build Dependencies > Build Customizations and checking the box for masm (.targets, .props). Then right click the .asm file in Solution Explorer > Properties and make sure Item Type is set to Microsoft Macro Assembler.*

Compiling and running shows that the direct syscall for `NtQuerySystemInformation` works!

![alt text](..\images\hells-gate-4.png)

## Creating a YARA Rule

Something that I personally want to do better is to be able to also create defenses or ways to identify these techniques, essentially answering the question of "Ok we know how this technique works, how can we create a detection for it?" For this, YARA will do the trick.

Creating a high fidelity YARA rule can be a bit tricky and admittedly I don't have too much experience creating them so what better way to learn than by just doing it with malware techniques I've implemented myself since I already know the source code. To create a high fidelity detection, we should pinpoint unique indiciators of what this executable is achieving, create YARA conditions within the rules to match those indicators, and combine those conditions. So for this technique specifically, a couple of the unique things that come to mind are:

- The "Hells Descent" assembly stub to perform the direct syscall
- PEB walking

IDA steps that I did:
- Imported the executable in IDA
- Opened a pseudocode subview (View > Subview > Generate pseudocode)
- Snapped the pseudocode subview to the right, right clicked and synced it with the IDA view (graph/disassembler view), this is so that while I go through the source code I can also follow it along within the disassembler
- Added hex bytes to disassmbly (Options > General > Number of opcode bytes > set to 8)

After doing the above steps, I went to the `HellsDescent` function call and this is how it looks like:

![alt text](..\images\hells-gate-5.png)

For this we see a contiguous byte sequence for `HellDescent` being `4C 8B D1 8B 05 85 05 00 00 0F 05 C3`. 

We can use this to create a YARA rule with the byte sequence being, `4C 8B D1 8B 05 ?? ?? ?? ?? 0F 05 C3. The ?? ?? ?? ??` The `?? ?? ?? ??` after `8B 05` are wildcards because that's a relative offset to wSystemCall which will change depending on where the variable ends up in memory.

I won't go over the basics of creating a YARA rule since there's plenty of resources and documentation out there, but so far a basic Hell's Gate YARA rule would look something like this:

```yara
rule HellsGate_DirectSyscall
{
    meta:
        description = "Simple example of HellsGate yara rule"
        author = "0xEcto"

    strings:
        $direct_syscall_stub = { 4C 8B D1 8B 05 ?? ?? ?? ?? 0F 05 C3 }

    condition:
        uint16(0) == 0x5A4D and $direct_syscall_stub
}
```

For the other unique indicator of walking the PEB, one of the steps needed to do that is accessing the gs register

![alt text](..\images\hells-gate-6.png)

At offset `0x140011D33` we can see the instruction `mov rax, gs:60h` which compiles to the byte sequence `65 48 8B 04 25 60 00 00 00`. This is the `__readgsqword(0x60)` call in our C code. The GS register points to the Thread Environment Block (TEB), a per-thread structure that Windows maintains for each thread. At offset `0x60` within the TEB (for 64-bit processes) is a pointer to the Process Environment Block (PEB). So this instruction reads the TEB to get the PEB address, which is the starting point for walking the module list to find ntdll. Legitimate software rarely accesses the PEB this way, so this is a strong behavioral indicator we can add to our rule.

Combining these two indicators, the direct syscall stub and PEB access via the GS register, gives us a simple but robust way of detecting this technique. Rule:

```yara
rule HellsGate_DirectSyscall
{
    meta:
        description = "Simple rule to detect Hell's Gate direct syscall stub with PEB walking"
        author = "0xEcto"

    strings:
        $peb_access = { 65 48 8B 04 25 60 00 00 00 }
        $direct_syscall_stub = { 4C 8B D1 8B 05 ?? ?? ?? ?? 0F 05 C3 }

    condition:
        uint16(0) == 0x5A4D and all of them
}
```

Running the YARA rule against our executable with `-s` to print the matching strings shows that our YARA rule works and matched on the Hell's Gate executable that was developed!

![alt text](..\images\hells-gate-7.png)

## Conclusion
To recap, Hell's Gate dynamically resolves syscall numbers at runtime by parsing `ntdll.dll`'s Export Address Table directly from memory, extracting the syscall number from the function's raw bytes, and executing the syscall through a custom assembly stub. This bypasses user-mode API hooks placed by EDR products because the hooked function is never actually called.

It's worth noting that Hell's Gate is a direct syscall technique, meaning the syscall instruction executes from within our own code's memory space. Modern EDRs have adapted to detect this by inspecting the call stack: if a syscall originates from a memory region outside of `ntdll.dll`, it raises a red flag. This limitation led to the development of indirect syscall techniques, where the execution jumps to the legitimate syscall instruction inside `ntdll.dll` so the call stack looks normal.

Additionally, Hell's Gate assumes the target function has not been hooked. If an EDR has overwritten the first few bytes of the function, the expected byte pattern (`4c 8b d1 b8`) won't be there, and the syscall number extraction will fail. This is what led to the creation of Halo's Gate, which looks at neighboring unhooked functions and calculates the target syscall number based on the fact that syscall numbers increment sequentially. Tartarus' Gate took it a step further by checking for hooks at additional byte offsets, since some EDRs started placing hooks at byte 4 instead of byte 1.