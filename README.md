# linux

Linux system calls for Foundation programs that run close to the kernel: an init, a recovery
environment, a system service. The standard library stays portable; this package holds what only
Linux has.

| Area | Functions |
| --- | --- |
| Signals | `HoldTermination`, `WaitTermination`, `RequestTermination`, `WatchSignals`, `NextSignal` |
| Mounts | `Mount`, `Unmount`, `ChangeRoot`, `MountMapped` (idmapped mounts), and the mount flag functions |
| Encryption | `AddEncryptionKey`, `RemoveEncryptionKey`, `SetEncryptionPolicy` (fscrypt v2 policies) |
| Devices | `Open`, `File.Control`, `MakeCharacterDevice`, `MakeBlockDevice`, `NVMeHealthLog` |
| Files | `ReadRange`, `WriteRange`, `WriteWhole`, `HardLink`, `SymbolicLink`, `ReadLink`, `ResolvePath`, `SyncPath`, `Status`, `SameFile`, `MakeDirectory`, `Rename`, `RemovePath`, `OpenToInspect`, `CreateNew`, `DescriptorStatus`, `DescriptorDevice`, `ModifiedTime`, `ChangeOwner`, `ChangeLinkOwner`, `Owner`, `FreeSpace` |
| Processes | `Start`, `Reap`, `WaitFor`, `Signal`, `End`, `Alive`, `ProcessGroup`, `AdoptOrphans`, `DenyDumping`, `Fork`, `Execute`, `RunAttached`, `RunFed`, `Process`, `User`, `Pause` |
| Confinement | `LandlockVersion`, `NewLandlockRules`, `LandlockRules.Allow`, `LandlockRules.Enforce`, `LandlockFileRights`, `LandlockReadOnly`, `ForbidNewPrivileges`; `NewSeccompFilter`, `SeccompFilter.Refuse`, `SeccompFilter.Hand`, `SeccompFilter.CloseSocketDomain`, `SeccompFilter.Install`, `SyscallNumber`; `NextSeccompNotice`, `SeccompNotice.Argument`, `ContinueCall`, `FailCall`, `ReturnFromCall`, `CallStillWaiting`, `AnswerWithDescriptor`, `ReadProcessMemory`, `ReadProcessText`, `OpenProcess`, `TakeDescriptor` |
| Links | `EvalSymlinks` follows every symbolic link in a path, with the results and error texts of Go's `filepath.EvalSymlinks` |
| Roots | `OpenRoot`; `Root.Open`, `Status`, `ReadLink`, `MakeDirectory`, `ChangeOwner`, `ChangeMode`, `SetTimes`, `SymbolicLink`, `Remove`, `RemoveAll`, `Rename`, `List`, `MakeAll`, `IsDirectory`: file operations confined beneath a directory, as Go's `os.Root` |
| Descriptors | `OpenFile` with `ReadOnlyFlag`, `WriteOnlyFlag`, `ReadWriteFlag`, `CreateFlag`, `ExclusiveFlag`, `TruncateFlag`, `AppendFlag`, `DirectoryFlag`, `NoFollowFlag`; `LockDescriptor`, `Poller`, `Pipe`, `SocketPair`, `OpenToRead`, `OpenToAppend`, `OpenToUpdate`, `OpenToWrite`, `OpenToReplace`, `OpenDirectory`, `ReadSome`, `WriteSome`, `DoNotWait`, `CloseDescriptor`, `Poller.WatchWritable`, `Poller.Descriptor`, `IgnoreBrokenPipes`, `IgnoreSignal` |
| Memory | `MemoryFile`, `Resize`, `Map`, `Mapping.Read`, `Mapping.Write` |
| Sockets | `ListenLocal`, `ListenInternet`, `BindLocal`, `BindInternet`, `Accept`, `ReceiveDatagram`, `WantSenders`, `ReceiveLocalFrom`, `SendLocalTo`, `LocalDatagram`, `PacketSocket`, `RouteSocket`, `Socket.Send`, `Socket.Receive`, `Socket.Descriptor`, `PeerUser`, `ConnectInternet`, `ConnectOutcome`, `LocalAddress`, `RemoteAddress`, `AllowBroadcast`, `SendTo`, `ReceiveFrom`, `InterfaceAddresses`, `InterfaceHolding`, `InterfaceReaching`, `WriteWithDescriptor`, `ReadWithDescriptor`, `ReadWithDescriptors` |
| System | `Restart`, `PowerOff`, `LoadModule`, `LockMemory`, `LockMemoryOnDemand`, `KeepCtrlAltDel`, `LocalTimeOf`, `LocalStamp`, `KernelName`, `KernelRelease`, `KernelVersion`, `Machine`, `HostName`, `SetHostName`, `ListenUevents`, `NextUevent`, `BroadcastUevent`, `RenameInterface`, `MonotonicMicroseconds`, `RunTool`, `StartToolLines`, `FindProgram`, `Environment`, `SetEnvironment`, `SameContent`, `CopyFile`, `CopySome`, `SyncDescriptor`, `Duplicate`, `User`, `EffectiveUser`, `RemoveEmptyDirectory`, `ZoneName`, `UTCTimeOf`, `UTCStamp`, `SetClock`, `ClockMicroseconds`, `ReloadZone`, `KernelLog`, `Sync` |

Failures come back as `Error`, which names the common kernel errors and carries the number of any
other. `Describe` turns one into a sentence.

## Use

```
dependency linux ^0.1.0 registry foundation
```

```foundation
import linux

fn mountProc() bool {
    const flags = linux.NoSetUser() | linux.NoDevices() | linux.NoExecute()
    const mounted = linux.Mount("proc", "/proc", "proc", flags, "")
    match mounted {
        Ok: true
        Err(error): false
    }
}
```

## Native code

The system calls are reached through a small C adapter under `native/`, compiled with every program
that uses the package. It is declared for the `linux` target only; on other platforms the package
checks but does not link.

## Develop

```sh
foundationc package resolve . --target linux
foundationc test .
foundationc lint .
```

## License

MIT OR Apache-2.0.
