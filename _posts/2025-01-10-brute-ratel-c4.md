---
layout: post
title: Brute Ratel C4 Deep Dive Analysis
subtitle: 
date: 2025-01-10 18:30:00 +0700
tags:
- malware
- threatintel
---

# Brute Ratel C4 (aka Sown9 malware)

---

## Execution Flow

![image.png](../assets/2025-01-10-brute-ratel-c4/image.png)

The initial DLL is likely proxy-loaded by a legitimate application. The DLL decrypts shellcode and performs Module Stomping into chakra.dll. The shellcode then decrypts the final payload — a PE file with a stripped MZ header — and uses APC Queue Injection to execute it.

| File Name | version.dll |
| --- | --- |
| MD5 | 40CF9AA296DCB7B26400745EB08A1047 |

---

## Stage 1 — Module Stomping

### Dynamic API Resolution

All APIs are dynamically loaded at runtime. API names are hashed using the following algorithm:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%201.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%202.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%203.png)

```python
malware_bytes = b'\x53\xd2\x5a\x33'
def version_hash(api_name, malware_bytes):
    hash1 = 0
    hash2 = 1
    for i in api_name + malware_bytes:
        hash2 = (i + hash2) % 0xfff1
        hash1 = (hash2 + hash1) % 0xfff1
    return hash2 | (hash1 << 16)
```

<details markdown="1">
<summary>Resolved API Names</summary>

```
RtlAllocateHeap
RtlUnicodeToMultiByteN
FreeLibrary
CreateTimerQueueTimer
SystemFunction032
LdrUnloadDll
LdrGetProcedureAddress
RtlFreeSid
RtlEqualSid
NtProtectVirtualMemory
NtDelayExecution
NtWaitForSingleObject
NtClose
NtSetInformationProcess
RtlAllocateAndInitializeSid
NtCreateThreadEx
LoadLibraryW
LoadLibraryExW
CreateMutexExW
GetLastError
LocalAlloc
LocalFree
BCryptOpenAlgorithmProvider
BCryptGetProperty
BCryptCreateHash
BCryptHashData
BCryptFinishHash
BCryptDestroyHash
BCryptCloseAlgorithmProvider
CryptStringToBinaryA
```

</details>

DLL names are also decrypted at runtime by adding a hardcoded key:

```python
key = 0x5EFD
def decrypt_dll_name(enc, key):
    dll = ''
    for i in range(0, len(enc), 2):
        dll += chr((int.from_bytes(enc[i: i + 2], 'little') + key) & 0xff)
    return dll
```

<details markdown="1">
<summary>Decrypted DLL Names</summary>

```
ntdll.dll
kernel32.dll
bcrypt.dll
crypt32.dll
cryptsp.dll
chakra.dll
```

</details>

### Shellcode Decryption

After resolving APIs, the malware creates a mutex named `43bac63d`. If the mutex already exists, the malware exits. Otherwise, it proceeds to decrypt the shellcode.

![image.png](../assets/2025-01-10-brute-ratel-c4/image%204.png)

The shellcode is RC4-encrypted and base64-encoded.

The RC4 decryption key is derived by computing the SHA256 hash of the hardcoded string `4h94triAxQvfyU6v9AZ012`.

![image.png](../assets/2025-01-10-brute-ratel-c4/image%205.png)

CyberChef recipe for shellcode decryption: [cyberchef_decrypt_shellcode](https://gchq.github.io/CyberChef/#recipe=From_Base64('A-Za-z0-9%2B/%3D',true,false)RC4(%7B'option':'Hex','string':'574482c343392afe7aab041ca3ced97fdf40487bcd08848ba589d8da10d7b754'%7D,'Latin1','Latin1'))

### Module Stomping

To execute code under the image of a legitimate DLL, the malware employs module stomping.

The DLL selected for stomping is `chakra.dll`.

![image.png](../assets/2025-01-10-brute-ratel-c4/image%206.png)

The malware then locates a section whose size is greater than or equal to the shellcode size and changes its memory protection:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%207.png)

Next, the malware clears the entire section and decrypts the shellcode into it:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%208.png)

Finally, the malware validates the shellcode by comparing its SHA256 hash against a hardcoded value. If valid, the malware invokes the shellcode:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%209.png)

### Anti-Debug

The malware employs a timing-based anti-debug technique. It uses `CreateTimerQueueTimer` to schedule the deallocation of the `chakra.dll` memory region — which contains the shellcode about to be executed — after `0x1388` milliseconds (approximately 5 seconds). During debugging, if the analyst spends more than 5 seconds stepping through this code, the memory is freed prematurely, causing the program to crash.

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2010.png)

> **Bypass:** To bypass this technique during debugging, set RIP to the instruction immediately following the `CreateTimerQueueTimer` call, or NOP out the instructions related to this API.

---

## Stage 2 — Shellcode Execution

### Anti-Debug

The malware checks the `NtGlobalFlag` field in the PEB to determine whether it is running under a debugger. If a debugger is detected, the malware exits.

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2011.png)

### Dynamic API Resolution

The API name hashing algorithm has changed from Stage 1. DLL names are also hashed using this algorithm, with one difference — all characters in the DLL name are converted to uppercase before hashing.

**For API names:**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2012.png)

**For DLL names:**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2013.png)

```python
def version_hash(api_name, lib):
    r8d = 0x10
    for al in api_name:
        edx = al
        eax = (edx + r8d) & 0xFFFFFFFF
        edx = eax >> 8
        eax = (eax + edx) & 0xFFFFFFFF
        r8d = (eax << 7) & 0xFFFFFFFF
        r8d ^= eax

    eax = r8d ^ 9
    r8d = (r8d + eax) & 0xFFFFFFFF
    eax = r8d
    eax = ((eax << 13) & 0xFFFFFFFF) ^ r8d
    r8d = (eax >> 19) & 0xFFFFFFFF
    eax = (eax + r8d) & 0xFFFFFFFF

    return eax
```

<details markdown="1">
<summary>Resolved DLL Names</summary>

```
kernelbase.dll
kernel32.dll
```

</details>

<details markdown="1">
<summary>Resolved API Names</summary>

```
RtlInitializeResource
NtCreateThreadEx
NtAlertResumeThread
QueueUserAPC
NtQueueApcThread
NtGetContextThread
NtSetContextThread
GetThreadContext
SetThreadContext
GetSystemTimeAsFileTime
LoadLibraryExA
RtlLookupFunctionEntry
RtlAllocateHeap
BaseThreadInitThunk
NtQueryInformationThread
RtlUserThreadStart
NtProtectVirtualMemory
NtFlushInstructionCache
RtlFreeHeap
LdrGetDllHandleEx
LdrGetProcedureAddress
RtlExitUserThread
CreateThread
SetProcessValidCallTargets
GetEnvironmentStringsA
FreeEnvironmentStringsA
GetComputerNameExA
GetUserNameA
DnsQuery_A
DnsFree
WSAStartup
WSACleanup
gethostbyname
inet_ntoa
NtAllocateVirtualMemory
```

</details>

### Hook Bypass

Before calling any API, the malware checks whether it has been hooked by inspecting the first bytes for instruction opcodes such as `0xE9`, `0xCC`, `0xC3`, etc.

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2014.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2015.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2016.png)

If a hook or breakpoint is detected, the malware resolves the corresponding API from ntdll and invokes it via a jump instruction (indirect system call):

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2017.png)

### APC Queue Injection — Thread Hijacking

#### Payload Decryption

In addition to the code section, the malware uses three data sections:

- **Control Data**
- **Encrypted Config Data**
- **Encrypted PE Payload**

In the current sample, the control data is minimal — most values are null:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2018.png)

The only meaningful value in the config is `0x67DBEA0A`, which serves as the expiration timestamp:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2019.png)

> **Expiration time:** 2025-03-20 10:12:26 UTC

The encrypted config is decrypted in the next stage.

The PE payload is decrypted using RC4. The key is selected based on the control data:

- **var1 = 2**

  ![image.png](../assets/2025-01-10-brute-ratel-c4/image%2020.png)

- **var1 = 3**

  ![image.png](../assets/2025-01-10-brute-ratel-c4/image%2021.png)

- **var1 = 4 or 5**

  ![image.png](../assets/2025-01-10-brute-ratel-c4/image%2022.png)

- **var1 = 6**

  ![image.png](../assets/2025-01-10-brute-ratel-c4/image%2023.png)

- **var1 = 7**

  ![image.png](../assets/2025-01-10-brute-ratel-c4/image%2024.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2025.png)

**In the current config, `var1 = 0`, so the key is the last 8 bytes of the encrypted data:**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2026.png)

If control data is present, the malware decrypts it using RC4 with a key derived by XORing the base key with `systemtime - expire date`:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2027.png)

Finally, the PE payload is decrypted using RC4.

CyberChef recipe for PE payload decryption: [cyberchef](https://gchq.github.io/CyberChef/#recipe=RC4(%7B'option':'Hex','string':'6B%209A%20BD%203B%202C%20D5%2085%201C'%7D,'Latin1','Latin1')&oeol=NEL)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2025.png)

> **Note:** The Stage 1 config decryption key is the last 8 bytes if `lpKey` exists (i.e., when the PE payload decryption key is not taken from the end). Otherwise, the key is 8 bytes starting from the 16th byte from the end of the decrypted PE payload.

#### APC Queue Injection

The malware manually maps the PE into a newly allocated memory region, then performs relocation. Since the DLL does not import functions via the IAT, the IAT resolution step is skipped.

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2028.png)

The malware then reuses the anti-debug technique — checking `NtGlobalFlag` in the PEB. If no debugger is detected, it restores the proper memory protection for each section:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2029.png)

The malware also constructs a struct containing the data passed as parameters for payload execution:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2030.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2031.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2032.png)

<details markdown="1">
<summary>Injection Struct</summary>

```c
struct inject
{
    __int64 data1;
    __int64 size_data1;
    char *key_rc4_for_config;
    __int64 address_3E4CA;
    __int64 payload_imagebase;
    __int64 payload_size_of_image;
    IMAGE_SECTION_HEADER *payload_section_header;
    __int64 payload_number_section;
    __int64 field_40;
    __int64 handleUnknown_lib;
    __int64 size_unknownlib;
    __int64 size_of_image_unknownlib;
    __int64 SizeOfCode_unknownlib;
    __int64 BaseOfCode_unknownlib;
    void (__stdcall *RtlInitializeResource)(PRTL_RESOURCE Resource);
    __int64 lib;
    __int64 var_n;
    __int64 lpBUffer;
    __int64 field_90;
    __int64 field_98;
    __int64 field_A0;
    __int64 field_A8;
    __int64 field_B0;
    __int64 field_B8;
    __int64 field_C0;
    __int64 field_C8;
    __int64 field_D0;
    __int64 field_D8;
    __int64 field_E0;
    __int64 field_E8;
    __int64 field_F0;
    __int64 field_F8;
    __int64 field_100;
    __int64 field_108;
    __int64 field_110;
    __int64 field_118;
    __int64 field_120;
    __int64 ntdllHandle;
    __int64 kernel32_handle;
    __int64 kernelbase_handle;
};
```

</details>

#### Payload Execution Methods

The malware selects the payload execution method based on the control data. Three methods are supported:

**1. Direct EntryPoint Call**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2033.png)

**2. Thread Hijacking**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2034.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2035.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2036.png)

**3. Queue APC Injection**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2037.png)

---

## Stage 3 — Final DLL

### Dynamic API Resolution

The API hashing algorithm remains the same as Stage 2, with a slightly different implementation:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2038.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2039.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2040.png)

<details markdown="1">
<summary>Resolved API Names</summary>

```
__getmainargs                          __wgetmainargs
CDLocateCheckSum                       CorExitProcess
CorBindToRuntime                       CLRCreateInstance
AmsiScanBuffer                         ADsGetObject
ADsOpenObject                          BCryptGenerateSymmetricKey
BCryptCloseAlgorithmProvider           BCryptDestroyKey
BCryptOpenAlgorithmProvider            BCryptSetProperty
BCryptGetProperty                      BCryptDecrypt
BCryptEncrypt                          CredUIPromptForWindowsCredentialsW
CredUnPackAuthenticationBufferW        SymInitializeW
SymCleanup                             EnumerateLoadedModulesW64
DnsGetCacheDataTable                   DnsWriteQuestionToBuffer_UTF8
DnsExtractRecordsFromMessage_UTF8      DnsQuery_A
DnsFree                                GdipCreateBitmapFromHBITMAP
GdipGetImageEncoders                   GdipGetImageEncodersSize
GdipSaveImageToStream                  GdiplusShutdown
GdiplusStartup                         GetNetworkParams
GetIpNetTable                          GetIpForwardTable
IcmpCreateFile                         IcmpSendEcho
IcmpCloseHandle                        GetExtendedTcpTable
GetExtendedUdpTable                    GetAdaptersInfo
WNetAddConnection2A                    WNetCancelConnection2A
ASN1BERDotVal2Eoid                     ASN1_CloseDecoder
ASN1_CloseEncoder                      ASN1_CloseModule
ASN1_CreateDecoder                     ASN1_CreateEncoder
ASN1_CreateModule                      ASN1_FreeEncoded
_localtime64_s                         _localtime32_s
asctime_s                              _wcsicmp
sscanf_s                               strtoul
swscanf_s                              wcscat_s
ctime                                  memcmp
_flushall                              _dup
_dup2                                  _open_osfhandle
atol                                   rand
srand                                  sprintf
strtok                                 swprintf_s
wcsstr                                 time
NetUserEnum                            NetUserGetInfo
NetUserModalsGet                       DsGetDcNameW
DsGetDcOpenW                           DsGetDcNextW
DsGetDcCloseW                          NetApiBufferFree
NetShareEnum                           NetSessionEnum
NetGroupGetUsers                       NetLocalGroupEnum
NetLocalGroupGetMembers                MD5Init
MD5Update                              MD5Final
_vsnprintf                             _vsnwprintf
memcpy                                 SafeArrayGetElement
SafeArrayGetLBound                     SafeArrayGetUBound
SysFreeString                          VariantClear
SystemTimeToVariantTime                VariantChangeType
VariantTimeToSystemTime                VarFormatDateTime
SafeArrayDestroy                       SysAllocString
SafeArrayPutElement                    SafeArrayCreate
SafeArrayLock                          SafeArrayUnlock
I_RpcBindingInqSecurityContext         MesDecodeIncrementalHandleCreate
NdrClientCall2                         NdrMesTypeFree2
RpcBindingFree                         RpcBindingFromStringBindingW
RpcBindingSetAuthInfoExW               RpcBindingSetOption
RpcStringBindingComposeW               RpcStringFreeW
UuidToStringW                          UuidCreate
FreeContextBuffer                      QueryContextAttributesA
AcquireCredentialsHandleW              InitializeSecurityContextW
FreeCredentialsHandle                  DeleteSecurityContext
WSManInitialize                        WSManCreateSession
WSManSetSessionOption                  WSManCreateShell
WSManRunShellCommand                   WSManReceiveShellOutput
WSManCloseShell                        WSManCloseCommand
WSManCloseSession                      WSManCloseOperation
WSManDeinitialize                      WTSRegisterSessionNotification
WTSUnRegisterSessionNotification       WTSEnumerateSessionsW
WTSQuerySessionInformationW            WTSFreeMemory
WTSOpenServerA                         WTSEnumerateProcessesA
WTSCloseServer                         CreateProcessWithLogonW
CreateProcessWithTokenW                AdjustTokenPrivileges
LookupPrivilegeNameW                   RegCloseKey
RegEnumKeyExW                          RegEnumValueW
RegOpenKeyExA                          RegQueryInfoKeyW
RegQueryValueExW                       CloseServiceHandle
EnumServicesStatusW                    OpenSCManagerA
OpenServiceW                           ChangeServiceConfigW
QueryServiceConfigW                    QueryServiceStatus
CreateServiceW                         StartServiceA
DeleteService                          LookupAccountNameW
ConvertSidToStringSidW                 SystemFunction025
GetSidSubAuthority                     GetSidSubAuthorityCount
CryptAcquireContextA                   CryptCreateHash
CryptDestroyHash                       CryptGetHashParam
CryptHashData                          CryptReleaseContext
LsaClose                               LsaFreeMemory
LsaOpenPolicy                          LsaQueryInformationPolicy
LookupPrivilegeDisplayNameW            QueryServiceConfig2W
RegOpenKeyExW                          CryptAcquireContextW
CryptDecrypt                           CryptDestroyKey
CryptExportKey                         CryptGenKey
CryptGetProvParam                      CryptImportKey
CryptSetKeyParam                       ControlService
OpenThreadToken                        GetFileSecurityW
GetSecurityDescriptorDacl              GetAce
MapGenericMask                         LookupPrivilegeValueA
PrivilegeCheck                         GetUserNameW
CreateProcessAsUserA                   DuplicateTokenEx
RevertToSelf                           SystemFunction036
LogonUserW                             ImpersonateLoggedOnUser
GetTokenInformation                    LookupAccountSidW
SystemFunction032                      InitializeSecurityDescriptor
SetSecurityDescriptorDacl              CryptBinaryToStringA
CryptBinaryToStringW                   CryptStringToBinaryA
CreateCompatibleDC                     SelectObject
BitBlt                                 CreateDIBSection
DeleteDC                               DeleteObject
GetCurrentObject                       GetObjectW
CreateCompatibleBitmap                 StretchBlt
SetStretchBltMode                      CreateRemoteThread
GetProcessId                           GetTickCount
VirtualAlloc                           VirtualAllocEx
WriteProcessMemory                     VirtualProtectEx
ReadProcessMemory                      SetNamedPipeHandleState
LocalAlloc                             VirtualFree
VirtualFreeEx                          QueueUserAPC
FileTimeToLocalFileTime                GetDateFormatA
GetTimeFormatA                         VirtualQuery
VirtualQueryEx                         GetSystemPowerStatus
GetSystemInfo                          IsProcessorFeaturePresent
GlobalMemoryStatusEx                   GetDiskFreeSpaceExA
GetFullPathNameW                       GetModuleHandleW
HeapReAlloc                            SetFilePointer
CreateThread                           LoadLibraryExA
CreateProcessA                         GlobalLock
GlobalUnlock                           CopyFileW
CreateDirectoryW                       CreateFileA
CreateFileW                            CreateMutexA
CreatePipe                             CreateToolhelp32Snapshot
DeleteFileW                            DuplicateHandle
ExitProcess                            FileTimeToSystemTime
FindClose                              FindFirstFileW
FindNextFileW                          GetComputerNameExW
GetCurrentDirectoryW                   GetCurrentProcessId
GetExitCodeProcess                     GetFileSizeEx
GetFileTime                            GetLastError
GetLogicalDrives                       GetModuleFileNameW
GetSystemTime                          RemoveDirectoryW
SetCurrentDirectoryW                   MoveFileW
PeekNamedPipe                          Process32FirstW
Process32NextW                         ReadFile
TerminateProcess                       ReleaseMutex
ResumeThread                           SetHandleInformation
SystemTimeToTzSpecificLocalTime        WaitForSingleObject
WriteFile                              GetExitCodeThread
LocalFree                              VirtualProtect
GetNativeSystemInfo                    QueryDosDeviceW
GetSystemTimeAsFileTime                GetConsoleWindow
AllocConsole                           FreeConsole
GetStdHandle                           SetStdHandle
GetFileAttributesW                     Thread32First
Thread32Next                           GetCurrentThreadId
SetFilePointerEx                       GetEnvironmentStringsW
FreeEnvironmentStringsW                WaitForSingleObjectEx
GlobalAlloc                            GlobalFree
IsWow64Process                         CancelSynchronousIo
BaseThreadInitThunk                    CreateNamedPipeW
ConnectNamedPipe                       DisconnectNamedPipe
InitializeProcThreadAttributeList      UpdateProcThreadAttribute
DeleteProcThreadAttributeList          SetProcessValidCallTargets
NtQueryInformationProcess              RtlCreateUserThread
NtMapViewOfSection                     NtCreateSection
RtlGUIDFromString                      RtlGetNtVersionNumbers
RtlInitUnicodeString                   RtlExitUserProcess
NtWriteVirtualMemory                   NtCreateTransaction
RtlSetCurrentTransaction               NtCreateFile
NtQuerySystemInformation               NtReadVirtualMemory
NtReadFile                             NtQueryInformationFile
NtUnmapViewOfSection                   RtlFreeUnicodeString
RtlStringFromGUID                      NtFlushInstructionCache
RtlRemoteCall                          RtlEqualString
RtlGetVersion                          NtQueueApcThread
NtAlertResumeThread                    RtlExitUserThread
RtlAllocateHeap                        RtlReAllocateHeap
RtlFreeHeap                            NtContinue
NtTestAlert                            NtGetContextThread
NtSetContextThread                     NtWaitForSingleObject
NtAllocateVirtualMemory                NtProtectVirtualMemory
NtClose                                NtOpenThread
NtCreateThreadEx                       NtTerminateThread
NtCreateEvent                          NtSignalAndWaitForSingleObject
NtOpenProcess                          NtOpenFile
NtFreeVirtualMemory                    NtSetEvent
RtlCaptureContext                      RtlCreateTimerQueue
RtlCreateTimer                         RtlDeleteTimerQueueEx
RtlDeleteTimer                         RtlRegisterWait
RtlDeregisterWaitEx                    NtWaitForKeyedEvent
RtlUserThreadStart                     LdrGetProcedureAddress
NtQueryVirtualMemory                   RtlSizeHeap
RtlAddVectoredExceptionHandler         RtlRemoveVectoredExceptionHandler
NtTraceEvent                           NtTraceControl
RtlAdjustPrivilege                     NtOpenProcessToken
TpAllocWork                            TpPostWork
TpReleaseWork                          NtSuspendThread
NtQueryInformationThread               NtResumeThread
LdrRegisterDllNotification             LdrUnregisterDllNotification
RtlLookupFunctionEntry                 RtlSetEnvironmentVar
RtlDosPathNameToNtPathName_U           CoCreateInstance
CoInitializeEx                         CoInitializeSecurity
CoSetProxyBlanket                      CoUninitialize
CoTaskMemFree                          StringFromGUID2
CreateStreamOnHGlobal                  EnumProcessModules
GetModuleFileNameExW                   EnumDeviceDrivers
GetProcessImageFileNameW               GetDeviceDriverFileNameW
ShellExecuteExA                        CommandLineToArgvW
LockWorkStation                        GetLastInputInfo
CreateWindowExW                        DefWindowProcA
DestroyWindow                          GetMessageW
PeekMessageW                           RegisterClassExW
RegisterPowerSettingNotification       UnregisterPowerSettingNotification
UnregisterClassW                       GetWindowTextW
IsWindowVisible                        EnumDesktopWindows
OpenClipboard                          GetClipboardData
CloseClipboard                         GetAsyncKeyState
GetKeyState                            ShowWindow
GetCursorInfo                          GetDesktopWindow
GetWindowRect                          GetIconInfo
DrawIconEx                             GetSystemMetrics
GetDC                                  SetProcessDpiAwarenessContext
GetFileVersionInfoSizeW                GetFileVersionInfoW
VerQueryValueW                         HttpQueryInfoA
InternetOpenW                          InternetConnectW
InternetCloseHandle                    HttpOpenRequestW
InternetSetOptionW                     HttpAddRequestHeadersW
HttpSendRequestA                       InternetReadFile
InternetQueryDataAvailable             WSAStartup
WSACleanup                             closesocket
getaddrinfo                            freeaddrinfo
socket                                 bind
listen                                 accept
recv                                   recvfrom
send                                   sendto
shutdown                               inet_ntoa
inet_addr                              htons
connect                                htonl
gethostbyname                          inet_pton
WSAGetLastError                        setsockopt
```

</details>

DLL names are decrypted using RC4 with a hardcoded key:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2041.png)

```python
from arc4 import ARC4

def rc4(data):
    cipher = ARC4(b'\x7b\x2d\x6c\x2c\x22\x20\x2b\x72\x33\x2f\x23\x7e\x26\x3b\x76\x5f')
    return cipher.decrypt(data)

def get_str(start):
    res = b''
    while True:
        c = get_bytes(start, 1, 0)
        if c == b'\x00':
            return res
        res += c
        start += 1

def patch(start, data):
    for i in range(len(data)):
        patch_byte(start + i, data[i])

start = 0x10036136  # start of array of encrypted dll names
while True:
    data = get_str(start)
    if data == b'':
        break
    buff = rc4(data)
    print(buff)
    patch(start, buff)
    start += len(data) + 1
```

<details markdown="1">
<summary>Decrypted DLL Names</summary>

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2042.png)

</details>

### Malware Initialization

In `DllMain`, the malware copies data from the injection struct (described above) into global variables, then dynamically loads all DLLs it will use:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2043.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2044.png)

#### Data Initialization

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2045.png)

#### Config Decryption

In the `mw_main` function, the malware decrypts the configuration:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2046.png)

First, the malware performs RC4 decryption on the encrypted config using the key saved from the previous stage:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2047.png)

Then it applies XOR decryption on data structures in the format `[size_encrypt][encrypt_data]` where `key = size_encrypt & 0xff`:

```python
from arc4 import *

cipher = ARC4(b'\x75\x22\x22\x22\x65\x24\x71\x71')
enc_ = open('enc_config.bin', 'rb').read()
enc_ = cipher.decrypt(enc_)

def cal_start(start, control):
    return start + control // 8

start_control = [0x8, 0x8, 0x8, 0x8, 0x8, 0x8, 0x20, 0x8, 0x10, 0x10, 0x10]
start = 0
for i in start_control:
    start = cal_start(start, i)

# [size:lpData]
decrypt_control = [32, 32, 16, 16, 16, 16, 16, 16, 16, 32, 32, 32, 32, 32, 16, 16, 16, 8, 8, 32, 32]

def xor_decrypt(start, data, control):
    lpdata = data[start:]
    j = control // 8
    buff = b''
    if control == 16:
        size = int.from_bytes(lpdata[:2], 'little')
        start = start + j + size
        enc = lpdata[j:]
        key = size & 0xff
        for i in range(size):
            c = enc[i] ^ key
            buff += c.to_bytes(1, 'little')
        return (buff, start)
    elif control == 32:
        size = int.from_bytes(lpdata[:4], 'little')
        start = start + size + j
        enc = lpdata[j:]
        key = size & 0xff
        for i in range(size):
            c = (enc[i] ^ key)
            buff += c.to_bytes(1, 'little')
        return (buff, start)
    else:
        size = lpdata[0]
        start = start + size + j
        enc = lpdata[j:]
        key = size
        for i in range(size):
            c = enc[i] ^ key
            buff += c.to_bytes(1, 'little')
        return (buff, start)

config = []
for control in decrypt_control:
    data, start = xor_decrypt(start, enc_, control)
    config.append(data)

for i in config:
    if i != b'':
        print(i.decode())
        print('-------------------------------------------')
    else:
        print("None\n--------------------------------------")
```

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2048.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2049.png)

### Host Information Gathering

Before initiating C2 communication, the malware collects basic system information: username, computer name, user token elevation status, process ID, module file name, process architecture, OS version, and network adapter information.

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2050.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2051.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2052.png)

This data is sent along with certain values extracted from the config:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2053.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2054.png)

### Main Flow

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2055.png)

### ETW Bypass

To bypass ETW (Event Tracing for Windows), the malware sets hardware breakpoints on APIs such as `AmsiScanBuffer`, `NtTraceEvent`, and `NtTraceControl`. It uses `RtlAddVectoredExceptionHandler` to handle the exceptions triggered when execution reaches these breakpoints, thereby altering the behavior of these APIs. [[1]](#references)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2056.png)

**Setting hardware breakpoints:**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2057.png)

**Exception handler:**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2058.png)

### Code Execution via Context Trampoline Chain

Rather than calling APIs directly, the malware constructs CONTEXT structs with register values set so that resuming each context executes the desired code. [[2]](#references) [[3]](#references)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2059.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2060.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2061.png)

It then uses APIs such as `NtQueueApcThread` or `RtlCreateTimer` with `NtContinue` as the callback function, passing the prepared context structs as parameters:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2062.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2063.png)

### Command and Control

Data exchanged with the remote server is RC4-encrypted using a key string decrypted from the config:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2064.png)

Two data transport methods are supported, depending on the config:

**1. Via `wininet.dll` APIs (HTTP):**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2065.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2066.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2067.png)

**2. Via DNS:**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2068.png)

Response data is base64-decoded and RC4-decrypted using the same key:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2069.png)

Before executing any C2 commands, the malware checks the expiration date — if expired, the malware exits:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2070.png)

#### C2 Command Dispatch

C2 command execution flow:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2071.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2072.png)

C2 handler functions are either called directly (as shown above) or invoked via thread hijacking or APC Queue:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2073.png)

To identify the command, the first 2 bytes of the received data serve as a signature. These signatures are compared against the bytes at offsets `0x10` and `0x18` of the C2 command structs stored starting at `0x10032740`:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2074.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2075.png)

The malware supports up to **113 commands**:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2076.png)

The following are notable commands supported by the malware:

#### Persistence Creation / Removal via Service

**Create Persistence:**

The persistence target can be a newly created file:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2077.png)

Or an existing file on the system:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2078.png)

A service is created with `AUTO_START` configuration:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2079.png)

**Remove Persistence:**

The previously created persistence service is removed:

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2080.png)

#### PipeShell

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2081.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2082.png)

#### Keylogger

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2083.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2084.png)

#### System Enumeration

**TCP/UDP Enumeration:**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2085.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2086.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2087.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2088.png)

**File System Enumeration:**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2089.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2090.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2091.png)

**Service Status Enumeration:**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2092.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2093.png)

**Process Enumeration:**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2094.png)

#### File Manipulation

**Create File:**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2095.png)

**Remove Directory:**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2096.png)

**Delete File:**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2097.png)

**Move File:**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2098.png)

**Run File:**

![image.png](../assets/2025-01-10-brute-ratel-c4/image%2099.png)

#### Run Shell

![image.png](../assets/2025-01-10-brute-ratel-c4/image%20100.png)

![image.png](../assets/2025-01-10-brute-ratel-c4/image%20101.png)

---

## Conclusion

### Summary

- Uses **Module Stomping**, **APC Queue Injection**, and **Thread Hijacking** for code execution and defense evasion
- Implements multiple evasion techniques including **ETW bypass**, **hook bypass**, **anti-debug**, and **anti-emulation**
- Supports a wide range of commands including pipe shell, service-based persistence, system information gathering, and keylogging

### IOC

| Type | Value |
| --- | --- |
| Hash (MD5) | `40CF9AA296DCB7B26400745EB08A1047` |
| Network | `www[.]programinndir[.]net` |

---

## References

1. [Blindside: A New Technique for EDR Evasion with Hardware Breakpoints](https://cymulate.com/blog/blindside-a-new-technique-for-edr-evasion-with-hardware-breakpoints/)
2. [QueueUserAPC-Trampoline.c](https://github.com/rad9800/misc/blob/main/bypasses/QueueUserAPC-Trampoline.c)
3. [RtlRegisterWait.c](https://github.com/rad9800/misc/blob/main/bypasses/RtlRegisterWait.c)

---

## TTP

| MITRE ATT&CK Technique | Implementation Detail |
| --- | --- |
| T1055 — Process Injection | APC Queue Injection, Thread Hijacking |
| T1574.001 — DLL Search Order Hijacking | Proxy loading via legitimate program |
| T1027 — Obfuscated Files or Information | Shellcode encryption, API hashing |
| T1140 — Deobfuscate/Decode Files or Information | RC4 decryption of config and C2 traffic |
| T1562.006 — Impair Defenses: ETW Bypass | Hardware breakpoint technique |
| T1057 — Process Discovery | Enumeration of running processes |
| T1082 — System Information Discovery | Collection of system metadata |
| T1546 — Event Triggered Execution | Service creation for persistence |
| T1056.001 — Input Capture: Keylogging | Implementation of keylogger functionality |
| T1041 — Exfiltration Over C2 Channel | Data exfiltration through encrypted C2 traffic |
| T1622 — Debugger Evasion | Timing, Debug Flag |
