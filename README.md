# linux

Linux system calls for Foundation programs that run close to the kernel: an init, a recovery
environment, a system service. The standard library stays portable; this package holds what only
Linux has.

| Area | Functions |
| --- | --- |
| Signals | `HoldTermination`, `WaitTermination`, `RequestTermination` |
| Mounts | `Mount`, `Unmount`, `ChangeRoot`, and the mount flag functions |
| Devices | `Open`, `File.Control`, `MakeCharacterDevice`, `MakeBlockDevice`, `NVMeHealthLog` |
| Files | `ReadRange`, `WriteRange`, `WriteWhole`, `HardLink`, `SymbolicLink`, `SyncPath`, `Status`, `SameFile`, `ChangeOwner`, `ChangeLinkOwner`, `Owner`, `FreeSpace` |
| Processes | `Execute`, `RunAttached`, `RunFed`, `Process`, `User`, `Pause` |
| Sockets | `LocalDatagram`, `PacketSocket`, `RouteSocket`, `Socket.Send`, `Socket.Receive`, `PeerUser` |
| System | `Restart`, `PowerOff`, `LoadModule`, `KernelRelease`, `Machine`, `KernelLog`, `Sync` |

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
