// Boot two Linux guests with Apple's Virtualization framework (Apple silicon) and join their network
// cards with a virtual cable, a pair of connected datagram sockets.
// Usage: twovm KERNEL INITRD DISK OUT_DIR TIMEOUT_S RECEIVER_CPUS ["receiver kernel arguments"]
import Foundation
import Virtualization

let a = CommandLine.arguments
guard a.count >= 7 else { fatalError("usage: twovm KERNEL INITRD DISK OUT_DIR TIMEOUT_S RECEIVER_CPUS [ARGS]") }

var cable: [Int32] = [0, 0]
guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &cable) == 0 else { fatalError("socketpair") }
for fd in cable {
    var send: Int32 = 2 << 20, receive: Int32 = 8 << 20
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &send, 4)
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &receive, 4)
}

func guest(_ role: String, _ cpus: Int, _ cable: Int32, _ mac: String, _ disk: String?, _ args: String)
    throws -> VZVirtualMachineConfiguration {
    let boot = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: a[1]))
    boot.initialRamdiskURL = URL(fileURLWithPath: a[2])
    boot.commandLine = "console=hvc0 panic=-1 loglevel=4 role=\(role) \(args)"
    let c = VZVirtualMachineConfiguration()
    c.bootLoader = boot
    c.cpuCount = cpus
    c.memorySize = 1536 << 20
    let log = "\(a[4])/\(role).log"
    FileManager.default.createFile(atPath: log, contents: nil)
    let console = VZVirtioConsoleDeviceSerialPortConfiguration()
    console.attachment = VZFileHandleSerialPortAttachment(
        fileHandleForReading: nil, fileHandleForWriting: FileHandle(forWritingAtPath: log)!)
    c.serialPorts = [console]
    c.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    let net = VZVirtioNetworkDeviceConfiguration()
    net.attachment = VZFileHandleNetworkDeviceAttachment(
        fileHandle: FileHandle(fileDescriptor: cable, closeOnDealloc: false))
    net.macAddress = VZMACAddress(string: mac)!
    c.networkDevices = [net]
    if let disk {
        c.storageDevices = [VZVirtioBlockDeviceConfiguration(
            attachment: try VZDiskImageStorageDeviceAttachment(url: URL(fileURLWithPath: disk), readOnly: true))]
    }
    try c.validate()
    return c
}

final class Delegate: NSObject, VZVirtualMachineDelegate {
    var running = 2
    func guestDidStop(_ vm: VZVirtualMachine) { running -= 1; if running == 0 { exit(0) } }
    func virtualMachine(_ vm: VZVirtualMachine, didStopWithError error: Error) { fail(error) }
}
func fail(_ error: Any) -> Never {
    FileHandle.standardError.write("twovm: \(error)\n".data(using: .utf8)!)
    exit(1)
}

let delegate = Delegate()
let machines = [
    VZVirtualMachine(configuration: try guest("receive", Int(a[6])!, cable[0], "52:54:00:00:00:02", nil,
                                              a.count > 7 ? a[7] : "")),
    VZVirtualMachine(configuration: try guest("send", 2, cable[1], "52:54:00:00:00:01", a[3], "")),
]
for vm in machines {
    vm.delegate = delegate
    vm.start { if case .failure(let error) = $0 { fail(error) } }
}
DispatchQueue.main.asyncAfter(deadline: .now() + Double(a[5])!) { fail("timeout") }
RunLoop.main.run()
