---
layout: post
title: EDR Evasion Research
subtitle: 
date: 2025-05-25 18:30:00 +0700
tags:
- malware
---

# EDR Evasion Research

---

## EDR — Endpoint Detection and Response

![image.png](../assets/2025-05-25-edr-evasion/image.png)

### How EDR Works

1. **Data Collection:** Collects data from endpoints via agents. Collected data includes: **Process Activity**, **File Manipulation**, **Network Activity**, **Registry Activity**, **Scheduled Task Activity**, **Service Activity**, **Driver/Module Activity**, **Device Operations**, **WMI Activity**, etc. This information is gathered from multiple sources — [EDR Telemetry Reference](https://www.edr-telemetry.com/windows.html).
2. **Data Analysis:** The EDR filters and analyzes data (rule-based, machine learning, etc.) to detect threats.
3. **Detection and Response:** When threats are identified, incident response mechanisms are triggered (alert, block, etc.).

### What EDR Typically Monitors

![image.png](../assets/2025-05-25-edr-evasion/image%201.png)

---

## Monitoring Techniques

### Hooking

For API monitoring, user-land hooks are commonly used by EDRs. The EDR hooks into "suspicious" APIs when a process starts, in order to monitor and manipulate their behavior.

![image.png](../assets/2025-05-25-edr-evasion/image%202.png)

**Common hooking techniques:**

- Min Hook (aka Inline Hook)
- IAT Hook

**Purpose:**

- Examine API input **arguments**
- Allow or block execution

**Reference material:**

[HOOK.pptx](../assets/2025-05-25-edr-evasion/HOOK.pptx)

### Process Instrumentation

A monitoring technique for processes based on a callback using the `PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION` structure.

![image.png](../assets/2025-05-25-edr-evasion/image%203.png)

![image.png](../assets/2025-05-25-edr-evasion/image%204.png)

Each time a syscall instruction completes and returns from kernel mode to user mode, the address pointed to by the `Callback` field in the `PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION` structure (if set) will be executed.

When the `Callback` value is set to `NULL`, all callbacks are removed.

The `NtSetProcessInformation` API is used to implement this technique.

**Capabilities:**

- Monitor the output of APIs
- Hunt for system calls
- Verify whether a system call was invoked from a user-mode module

<details markdown="1">
<summary>Example</summary>

![image.png](../assets/2025-05-25-edr-evasion/image%205.png)

Logging every native Windows API (NT API) call:

![image.png](../assets/2025-05-25-edr-evasion/image%206.png)

![image.png](../assets/2025-05-25-edr-evasion/image%207.png)

</details>

### Kernel Callbacks

Callback functions are not invoked directly by the programmer — they are triggered when certain events occur.

In the context of kernel callbacks, events such as process creation, registry key modifications, and other events defined by Microsoft (or when **drivers register with the operating system**) cause the driver's callback functions to fire when the corresponding registered event occurs.

![image.png](../assets/2025-05-25-edr-evasion/image%208.png)

**Commonly monitored events:**

- Process Creation
- Thread Creation
- Image Load

The EDR can register with the operating system to intervene in these processes before the process's threads execute — for example, inspecting the command line, the parent process, or injecting the EDR's monitoring DLL into the process.

![image.png](../assets/2025-05-25-edr-evasion/image%209.png)

<details markdown="1">
<summary>Example: Logging Process Creation</summary>

![image.png](../assets/2025-05-25-edr-evasion/image%2010.png)

![image.png](../assets/2025-05-25-edr-evasion/image%2011.png)

![image.png](../assets/2025-05-25-edr-evasion/image%2012.png)

</details>

### Thread Call Stacks

#### What is a Call Stack?

A call stack is the chain of function calls leading to the current point of execution.

![image.png](../assets/2025-05-25-edr-evasion/image%2013.png)

#### How Call Stacks Are Examined

From the call stack, the APIs being called can be logged. API call chains derived from the call stack can represent the behavior of a program.

![image.png](../assets/2025-05-25-edr-evasion/image%2014.png)

- **Blue:** Create File
- **Red:** File operation related to GUI
- **Green:** Thread initialization

Malicious behavior can be detected based on call stacks by identifying suspicious API chains:

![image.png](../assets/2025-05-25-edr-evasion/image%2015.png)

- **Blue:** Create Process
- **Red:** `call_stack_summary` indicates that the DLL loaded just before the process (`wmipese.exe`) was created is `wbemcons.dll`. This leads to the conclusion that the notepad process is related to a WMI Event Subscription — a **persistence mechanism**.

#### Information Collected During Call Stack Analysis

Monitoring tools typically collect three pieces of information when analyzing call stacks:

1. **Image** from which it was called — whether from a DLL or an EXE
2. **API name**
3. **Memory region** from which it was called — text section, stack, or heap

#### Detection Examples

**Executable File Dropped by an Unsigned Service DLL**

Rule (KQL):

![image.png](../assets/2025-05-25-edr-evasion/image%2016.png)

Detection:

![image.png](../assets/2025-05-25-edr-evasion/image%2017.png)

**Potential Library Load via ROP Gadgets**

Rule:

![image.png](../assets/2025-05-25-edr-evasion/image%2018.png)

Detection:

![image.png](../assets/2025-05-25-edr-evasion/image%2019.png)

---

## ETW and AMSI

### ETW — Event Tracing for Windows

ETW (Event Tracing for Windows) is a Windows event logging system that allows developers and administrators to monitor and analyze the performance of the system and the applications running on it.

**Mechanism:** ETW uses **event providers** to generate event data, which the system or applications can then collect and analyze.

#### Architecture

![image.png](../assets/2025-05-25-edr-evasion/image%2020.png)

**Controller:** Starts and stops event tracing sessions; enables/disables providers.

`logman` can be considered a controller with the following functions:

```
Verbs:
  create      Create a new data collector.
  query       Query data collector properties. If no name is given all data collectors are listed.
  start       Start an existing data collector and set the begin time to manual.
  stop        Stop an existing data collector and set the end time to manual.
  delete      Delete an existing data collector.
  update      Update an existing data collector's properties.
  import      Import a data collector set from an XML file.
  export      Export a data collector set to an XML file.
```

**Provider:** Sources that supply events.

- Examples: Active Directory Domain Services: SAM, Active Directory: NetLogon, etc. (use `logman query providers` to list them)
- A single provider can supply multiple event types: System Events, Error Events, Security Events

**Consumer:** Processes events.

- Receives and processes data in real time
- Data is used for analysis
- Examples: WPA (Windows Performance Analyzer) for performance analysis, Event Viewer for viewing events

**Workflow:** Providers are components registered with the operating system that can be triggered to send events when relevant activity occurs. Providers use APIs such as `EtwWriteEvent` to record events. Consumers process the events sent by providers.

**Event sources for providers:**

- **Kernel-Mode Providers:** Events directly from the Windows kernel
- **User-Mode Providers:** An application can register a provider to record logs

<details markdown="1">
<summary>Example: Create, Start, and Stop a Trace</summary>

```powershell
logman create trace example.etw -ets  # create a trace named example.etw
# 0x2038 is a bitmask for events using .NET Assembly Loading
# Keywords: LoaderKeyword, JitKeyword, NGenKeyword, InteropKeyword
# Microsoft-Windows-DotNETRuntime is the Provider
logman update example.etw -p Microsoft-Windows-DotNETRuntime 0x2038 -ets
logman stop example.etw -ets
```

If a .NET application uses `System.Reflection.Assembly.LoadFrom()`, it will trigger a log entry in ETW:

```csharp
using System.Reflection;

namespace Loader
{
    internal class Program
    {
        static void Main(string[] args)
        {
            Assembly assembly = Assembly.LoadFrom(@"C:\Users\admin\Desktop\Loader\Example\bin\Debug\Example.exe");
            assembly.EntryPoint.Invoke(null, null);
        }
    }
}
```

![image.png](../assets/2025-05-25-edr-evasion/image%2021.png)

</details>

#### ETWTi — Event Tracing for Windows Threat Intelligence

EDR products use ETWTi as a primary log source for analyzing suspicious behavior.

ETWTi provides critical information about processes, threads, memory allocation/read/write operations, driver events, etc. These behaviors supply valuable telemetry that enables EDRs to detect malicious activity — particularly injection techniques.

![image.png](../assets/2025-05-25-edr-evasion/image%2022.png)

##### How ETWTi Works

Within the native API functions in ntdll, ETWTi-related functions are called. These functions send data directly to the ETWTi provider.

For example, in `MiReadVirtualMemory` — a function called by [NtReadVirtualMemory](https://undocumented.ntinternals.net/index.html?page=UserMode%2FUndocumented%20Functions%2FMemory%20Management%2FVirtual%20Memory%2FNtReadVirtualMemory.html) — `EtwTiLogWriteVm` is invoked:

![image.png](../assets/2025-05-25-edr-evasion/image%2023.png)

A series of APIs related to memory/process/thread manipulation all have corresponding `EtwTi…` functions that are called:

![image.png](../assets/2025-05-25-edr-evasion/image%2024.png)

### AMSI — Anti-Malware Scan Interface

The Windows Anti-Malware Scan Interface (AMSI) is an interface that allows applications and services to integrate with it, enhancing real-time malware detection.

**Supports:** File/Memory/Stream scanning, URL/IP checking, etc.

#### AMSI Architecture

![image.png](../assets/2025-05-25-edr-evasion/image%2025.png)

- **Script-based malware:** AMSI scans scripts when they are executed. For .NET applications starting from .NET 4.8, AMSI is automatically loaded when an assembly is loaded.
- **Win32 applications:** AMSI provides APIs for scanning buffers, strings, etc.

![image.png](../assets/2025-05-25-edr-evasion/image%2026.png)

---

## Bypass Techniques

### Prerequisites — Hardware Breakpoints and Exception Handlers

**Hardware Breakpoints:** x86-64 provides 8 debug registers. Only the first 4 (DR0–DR3) can hold breakpoint addresses. DR6 is the debug status register, and DR7 describes the exception conditions (READ/WRITE/EXECUTE and which processor will raise the exception).

**Exception Handlers:** On Win64, when not under a debugger, exceptions are processed in the following order:

1. **Vectored Exception Handler (VEH):** Processed first. VEH is typically the preferred choice because a dedicated API exists for adding handlers, and the handler receives an `EXCEPTION_RECORD` containing the thread `CONTEXT` by default.
2. **Structured Exception Handler (SEH):** If VEH does not handle the exception, SEH is invoked based on the exception data in the Exception Table defined by the PE.
3. **Runtime Function Callbacks:** An additional runtime exception handling mechanism is available via `RtlInstallFunctionTableCallback` or `RtlAddFunctionTable`.
4. **Unhandled Exception Filter:** If none of the above handle the exception, `SetUnhandledExceptionFilter` can be used as a last resort.

In all cases, the thread `CONTEXT` at the point of the exception can be modified, allowing arbitrary control flow redirection.

### Syscall Tampering

Uses hardware breakpoints to hook right before the EDR inspects API parameters (at the beginning of a native API function). The original parameters are saved and replaced with arbitrary values to deceive the EDR. Then, immediately before the `syscall` instruction, a second hardware breakpoint fires and restores the saved parameters so the API executes with its intended arguments.

Each thread supports a maximum of 4 hardware breakpoints. Alternatively, the Single-Step Exception Trap (via the Trap Flag in RFLAGS) can be used without modifying memory, allowing up to 4 APIs to be tampered with per thread.

**Advantages:**
- Does not access or modify the process's memory

**Limitations:**
- Only effective when the EDR hooks native APIs; if the EDR hooks at the kernel32 level, this technique is ineffective
- Limited to 4 APIs per thread

#### Flow

![bypass-image.png](../assets/2025-05-25-edr-evasion/bypass-image.png)

#### Implementation

**Register a VEH with a custom handler for `STATUS_SINGLE_STEP` exceptions:**

Handling the API entry point — hiding parameters:

![bypass-image 1.png](../assets/2025-05-25-edr-evasion/bypass-image%201.png)

Handling the syscall instruction — restoring parameters:

![bypass-image 2.png](../assets/2025-05-25-edr-evasion/bypass-image%202.png)

**Locating the native API address:**

![bypass-image 3.png](../assets/2025-05-25-edr-evasion/bypass-image%203.png)

**Locating the syscall instruction** — syscall has opcode `[0x0F, 0x05]`:

![bypass-image 4.png](../assets/2025-05-25-edr-evasion/bypass-image%204.png)

**Setting hardware breakpoints at the resolved API entry address:**

![bypass-image 5.png](../assets/2025-05-25-edr-evasion/bypass-image%205.png)

#### Results

![bypass-image 6.png](../assets/2025-05-25-edr-evasion/bypass-image%206.png)

Debugging and inspecting parameters during tampering vs. when the API is actually executed at the syscall instruction.

All parameters of `NtCreateMutant` are zeroed out before the syscall:

![bypass-image 7.png](../assets/2025-05-25-edr-evasion/bypass-image%207.png)

#### Prevention

This technique uses the `SetThreadContext` API, which can be detected by monitoring via ETWTi (no hooking required). A [recent blog post](https://www.praetorian.com/blog/etw-threat-intelligence-and-hardware-breakpoints/) demonstrated using `NtContinue` to modify the thread context, which can bypass this monitoring method.

### Patchless AMSI Bypass via Hardware Breakpoints

#### When is an AMSI Bypass Needed?

![bypass-image 8.png](../assets/2025-05-25-edr-evasion/bypass-image%208.png)

AMSI scanning applies to:
- Windows scripting languages: PowerShell, VBS, JavaScript, VBA macros
- .NET 4.8 and above

> **Note:** Implementing unnecessary bypass techniques generates additional signatures, making detection easier.

#### Concept

Similar to the hook-based approach above, but targeting critical AMSI APIs. Instead of patching the AMSI DLL in memory, hardware breakpoints are used to intercept AMSI's malware-checking functions and force them to return desired values.

#### Implementation

![bypass-image 9.png](../assets/2025-05-25-edr-evasion/bypass-image%209.png)

**Handler:**

![bypass-image 10.png](../assets/2025-05-25-edr-evasion/bypass-image%2010.png)

![bypass-image 11.png](../assets/2025-05-25-edr-evasion/bypass-image%2011.png)

---

## References

1. [Through The EDR Lens — SteelCon 2023 (PDF)](https://mez0.cc/static/pdfs/Through%20The%20EDR%20Lense%20-%20Steelcon%202023.pdf)
2. [Peeling Back the Curtain with Call Stacks — Elastic Security Labs](https://www.elastic.co/security-labs/peeling-back-the-curtain-with-call-stacks)
3. [Introduction to Threat Intelligence ETW — undev.ninja](https://undev.ninja/introduction-to-threat-intelligence-etw/)
4. [Tampering with Windows Event Tracing — Palantir Blog](https://blog.palantir.com/tampering-with-windows-event-tracing-background-offense-and-defense-4be7ac62ac63)
5. [ETW Threat Intelligence and Hardware Breakpoints — Praetorian](https://www.praetorian.com/blog/etw-threat-intelligence-and-hardware-breakpoints/)
