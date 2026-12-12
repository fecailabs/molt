# Blockers and warnings

## Blockers (exit status 3)

| Code | Meaning |
|------|---------|
| `kernel-driver` | native subsystem or imports kernel modules: a driver, not a program |
| `efi-binary` | EFI application or driver |
| `not-an-executable` | a DLL; convert the program that loads it |
| `unsupported-architecture` | Itanium or another CPU no Linux desktop runs |
| `kernel-anti-cheat` | Vanguard, GameGuard, XIGNCODE3 or mhyprot: need a Windows kernel driver |
| `kernel-drm` | StarForce installs a kernel driver |

No strategy can work around a blocker.

## Warnings

| Code | Meaning |
|------|---------|
| `anti-cheat` | Easy Anti-Cheat or BattlEye: works under Proton only if the developer enabled it |
| `drm` | Denuvo or SecuROM may refuse to run or count activations |
| `protector` | Themida, VMProtect or Enigma often detect Wine as a debugger |
| `arm-binary` | ARM Windows code needs an ARM Linux host |
| `elevation` | the manifest asks for administrator rights; Wine grants them inside the prefix |
| `mixed-mode` | .NET assembly with native code; Wine is required |
