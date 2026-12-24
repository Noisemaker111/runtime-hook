# Native Windows x64 end-to-end verification of runtime-hook.exe + runtime_hook.dll.
# Compiles tests/target.c natively, launches it, injects runtime_hook.dll via LoadLibraryW,
# verifies symbols, hooking by symbol & RVA, arg/struct/float/stack capture & rewrite,
# forced return, live memory read/write + fault refusal, benchmarks, 25 multi-threaded
# install/remove cycles under load, clean unhook, and clean target exit.
param(
    [string]$RuntimeHook = "runtime-hook"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$buildDir = Join-Path $root "build\windows"
New-Item -ItemType Directory -Force -Path $buildDir | Out-Null

$targetExe = Join-Path $buildDir "target.exe"
$checks = 0
function Ok([string]$msg) { $script:checks++; Write-Host "ok   $msg" }
function Fail([string]$msg) { throw "FAIL: $msg" }

# Compile tests/target.c with clang (using MSVC SDK env from blood or system clang)
$clangArgs = @("-O2", "-D_CRT_SECURE_NO_WARNINGS", (Join-Path $root "tests\target.c"), "-o", $targetExe)
& clang @clangArgs
if ($LASTEXITCODE -ne 0) { Fail "clang failed compiling tests/target.c" }
Ok "compiled native Win64 target.exe"

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $targetExe
$psi.UseShellExecute = $false
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.CreateNoWindow = $true

$proc = New-Object System.Diagnostics.Process
$proc.StartInfo = $psi
[void]$proc.Start()

try {
    $ready = $proc.StandardOutput.ReadLine()
    if (-not $ready -or $ready -notmatch 'pid=(\d+)') { Fail "target.exe did not print ready/pid (got: $ready)" }
    $targetPid = $Matches[1]
    Ok "target.exe running (pid=$targetPid)"

    function Say([string]$cmd) {
        $proc.StandardInput.WriteLine($cmd)
        $proc.StandardInput.Flush()
        $line = $proc.StandardOutput.ReadLine()
        if ($null -eq $line) { Fail "target.exe closed stdout on '$cmd'" }
        return $line.Trim()
    }
    function Field([string]$line, [string]$key) {
        if ($line -match "(?:^|\s)$key=([^\s]+)") { return $Matches[1] }
        return $null
    }
    function HookCmd([string[]]$cmdArgs) {
        $out = & $RuntimeHook @cmdArgs 2>&1
        return ($out -join "`n").Trim()
    }
    function ReleaseAll() {
        [void](HookCmd @("unhook", $targetPid, "all"))
        [void](HookCmd @("events", $targetPid, "--timeout", "200"))
    }

    $tick0 = Say "tick"
    $baseHp = Field $tick0 "hp"

    $inj = (HookCmd @("inject", $targetPid)) -split "`n" | Select-Object -Last 1 | ConvertFrom-Json
    if (-not $inj.ok) { Fail "inject failed: $($inj | ConvertTo-Json -Compress)" }
    Ok "inject with LoadLibraryW ($($inj.library))"

    $ping = (HookCmd @("ping", $targetPid, "--count", "200")) | ConvertFrom-Json
    if (-not $ping.ok -or $ping.round_trips -ne 200) { Fail "ping failed" }
    Ok "named pipe answers (200 round-trips, median=$($ping.median_us)us, p99=$($ping.p99_us)us)"

    # 1. Hook by exported symbol + struct field + arg rewrite + forced return
    $hk1 = (HookCmd @("hook", $targetPid, "packet_send", "--cap", "peer=arg0->+16:cstr", "--cap", "data=arg1:hex[arg2]", "--cap", "len=arg2:u32", "--set", "arg2=4", "--set-out", "ret=999", "--ret", "i32")) | ConvertFrom-Json
    if (-not $hk1.ok -or $hk1.symbol -ne "packet_send") { Fail "hook packet_send failed: $($hk1 | ConvertTo-Json -Compress)" }
    Ok "hook by exported symbol (packet_send)"

    $tick1 = Say "tick"
    if ((Field $tick1 "sent") -ne "999") { Fail "forced return not seen: $tick1" }
    Ok "forced return value reaches caller (sent=999)"

    $evs1 = (HookCmd @("events", $targetPid, "--count", "2", "--timeout", "5000")) -split "`n" | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json }
    if ($evs1[0].values.peer -ne "10.0.0.2:7777" -or $evs1[0].values.len -ne 10 -or $evs1[0].set.arg2.new -ne 4) {
        Fail "unexpected packet_send event: $($evs1 | ConvertTo-Json -Depth 5 -Compress)"
    }
    Ok "arguments, struct field, and rewrite reported"
    ReleaseAll

    # 2. Symbols lookup + hook by RVA + float arg rewrite
    $syms = (HookCmd @("symbols", $targetPid, "damage_player")) | ConvertFrom-Json
    $rva = ($syms.symbols | Where-Object { $_.name -eq "damage_player" } | Select-Object -First 1).rva
    if (-not $rva) { Fail "symbols did not return damage_player RVA" }
    $hk2 = (HookCmd @("hook", $targetPid, "target.exe+$rva", "--cap", "name=arg0->+20:cstr", "--cap", "amount=farg1:f32", "--set", "farg1:f32=50", "--ret", "f32")) | ConvertFrom-Json
    if (-not $hk2.ok) { Fail "hook by RVA failed: $($hk2 | ConvertTo-Json -Compress)" }
    Ok "hook by RVA (target.exe+$rva)"

    $tick2 = Say "tick"
    if ((Field $tick2 "hp") -ne "50.00") { Fail "rewritten float arg not seen (was $baseHp): $tick2" }
    Ok "float argument rewritten (hp=50.00)"

    $evs2 = (HookCmd @("events", $targetPid, "--count", "2", "--timeout", "5000")) -split "`n" | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json }
    if ($evs2[0].values.name -ne "Rexxar" -or [double]$evs2[0].values.amount -ne 12.5 -or [double]$evs2[1].values.ret -ne 50) {
        Fail "unexpected damage_player events: $($evs2 | ConvertTo-Json -Depth 5 -Compress)"
    }
    Ok "float arg, struct string, and float return captured"
    ReleaseAll

    # 3. 10-argument stack arg capture + rewrite
    $hk3 = (HookCmd @("hook", $targetPid, "sum10", "--cap", "e=arg4:i32", "--cap", "j=arg9:i32", "--set", "arg9=1000", "--ret", "i64")) | ConvertFrom-Json
    if (-not $hk3.ok) { Fail "hook sum10 failed" }
    $tick3 = Say "tick"
    if ((Field $tick3 "sum") -ne "10285") { Fail "stack arg rewrite not seen: $tick3" }
    $evs3 = (HookCmd @("events", $targetPid, "--count", "2", "--timeout", "5000")) -split "`n" | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json }
    if ($evs3[0].values.e -ne 5 -or $evs3[0].values.j -ne 10 -or $evs3[1].values.ret -ne 10285) { Fail "unexpected sum10 events" }
    Ok "10-arg stack argument captured and rewritten"
    ReleaseAll

    # 4. Live memory read/write + unreadable fault refusal
    $rd1 = (HookCmd @("read", $targetPid, "@g_world->+0:u32")) | ConvertFrom-Json
    if (-not $rd1.ok -or $rd1.value -ne 2) { Fail "read g_world failed: $($rd1 | ConvertTo-Json -Compress)" }
    $wr1 = (HookCmd @("write", $targetPid, "@g_world->+0:u32=3")) | ConvertFrom-Json
    if (-not $wr1.ok) { Fail "write g_world failed" }
    $rd2 = (HookCmd @("read", $targetPid, "@g_world->+0:u32")) | ConvertFrom-Json
    if (-not $rd2.ok -or $rd2.value -ne 3) { Fail "write not visible" }
    $bad = (HookCmd @("read", $targetPid, "0x10:u64")) | ConvertFrom-Json
    if ($bad.ok) { Fail "unreadable address was not refused" }
    Ok "live memory read/write + bad pointer safely refused"

    # 5. Live call overhead benchmark on real Windows
    $b0 = Say "bench 2000000"; Write-Host "bench unhooked:     $b0"
    [void](HookCmd @("hook", $targetPid, "bench_target", "--when", "arg1==999999999999"))
    $b1 = Say "bench 2000000"; Write-Host "bench filtered:     $b1"
    ReleaseAll
    [void](HookCmd @("hook", $targetPid, "bench_target", "--cap", "a=arg0", "--ret", "u64"))
    $b2 = Say "bench 2000000"; Write-Host "bench entry+return: $b2"
    ReleaseAll

    # 6. 25 multi-threaded hook/unhook cycles under hammer
    [void](Say "hammer")
    for ($i = 0; $i -lt 25; $i++) {
        $h = (HookCmd @("hook", $targetPid, "hammer", "--cap", "x=arg0", "--ret", "u64")) | ConvertFrom-Json
        if (-not $h.ok) { Fail "hammer hook iter $i failed: $($h | ConvertTo-Json -Compress)" }
        $u = (HookCmd @("unhook", $targetPid, "all")) | ConvertFrom-Json
        if (-not $u.ok) { Fail "hammer unhook iter $i failed: $($u | ConvertTo-Json -Compress)" }
    }
    $calm = Say "calm"
    if ($calm -notmatch 'wrong=0') { Fail "results changed under load: $calm" }
    Ok "25 install/remove cycles under 4 threads: $calm"

    $list = (HookCmd @("list", $targetPid)) | ConvertFrom-Json
    if (-not $list.ok -or $list.hooks.Count -ne 0) { Fail "hooks left installed: $($list | ConvertTo-Json -Compress)" }
    Ok "nothing left hooked"

    [void](Say "tick")
    $proc.StandardInput.WriteLine("quit")
    $proc.StandardInput.Flush()
    if (-not $proc.WaitForExit(10000)) { Fail "target.exe did not exit cleanly" }
    if ($proc.ExitCode -ne 0) { Fail "target.exe exited with code $($proc.ExitCode)" }
    Ok "target.exe exited cleanly (code 0)"
    Write-Host "PASS: $checks checks"
} finally {
    if (-not $proc.HasExited) { $proc.Kill() }
    $proc.Dispose()
}
