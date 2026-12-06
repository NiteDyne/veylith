param(
    [string]$Tag = "",
    [string]$OutDir = "releases",
    [switch]$SkipBuild,
    [switch]$PruneOld
)

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($Tag)) {
    $cargoToml = [System.IO.File]::ReadAllText((Join-Path $repoRoot "Cargo.toml"))
    if ($cargoToml -match '(?ms)\[workspace\.package\][^\[]*?^\s*version\s*=\s*"([^"]+)"') {
        $Tag = "v$($Matches[1])-alpha"
    } else {
        throw "Failed to read [workspace.package].version from Cargo.toml"
    }
}

$outPath = if ([System.IO.Path]::IsPathRooted($OutDir)) {
    $OutDir
} else {
    Join-Path $repoRoot $OutDir
}
New-Item -ItemType Directory -Force -Path $outPath | Out-Null

Push-Location $repoRoot
try {
    if (-not $SkipBuild) {
        cargo build --release --workspace --locked
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release --workspace --locked failed ($LASTEXITCODE)"
        }

        $simExe = Join-Path $repoRoot "target\release\veylith-sim.exe"
        foreach ($scenario in @("all", "stark", "fcmp", "fuzz")) {
            & $simExe --scenario $scenario
            if ($LASTEXITCODE -ne 0) {
                throw "veylith-sim --scenario $scenario failed ($LASTEXITCODE)"
            }
        }

        $forensicsExe = Join-Path $repoRoot "target\release\bsc-forensics.exe"
        & $forensicsExe --demo
        if ($LASTEXITCODE -ne 0) {
            throw "bsc-forensics --demo failed ($LASTEXITCODE)"
        }
    }

    if ($PruneOld) {
        Get-ChildItem -Path $outPath -Filter "veylith-*-win64.zip*" -File -ErrorAction SilentlyContinue |
            Remove-Item -Force
    }

    $stagePath = Join-Path $outPath "stage"
    if (Test-Path $stagePath) {
        Remove-Item -Recurse -Force $stagePath
    }
    New-Item -ItemType Directory -Force -Path $stagePath | Out-Null

    $bins = @(
        "veylith-node.exe",
        "veylith-explorer.exe",
        "veylith-desktop.exe",
        "veylith-wallet.exe",
        "veylith-sim.exe",
        "bsc-forensics.exe"
    )
    foreach ($bin in $bins) {
        $srcBin = Join-Path $repoRoot "target\release\$bin"
        if (-not (Test-Path $srcBin)) {
            throw "Missing release binary '$srcBin'. Run without -SkipBuild first."
        }
        Copy-Item -Force $srcBin (Join-Path $stagePath $bin)
    }

    Copy-Item -Force (Join-Path $repoRoot "scripts\connect-public-testnet.bat") (Join-Path $stagePath "connect-public-testnet.bat")
    Copy-Item -Force (Join-Path $repoRoot "scripts\start-alpha-testnet.bat") (Join-Path $stagePath "start-alpha-testnet.bat")
    Copy-Item -Force (Join-Path $repoRoot "scripts\stop-alpha-testnet.bat") (Join-Path $stagePath "stop-alpha-testnet.bat")
    Copy-Item -Force (Join-Path $repoRoot "scripts\start-sim-visualizer.bat") (Join-Path $stagePath "start-sim-visualizer.bat")
    Copy-Item -Force (Join-Path $repoRoot "specs\public-alpha-testnet-genesis.json") (Join-Path $stagePath "public-alpha-testnet-genesis.json")
    Copy-Item -Force (Join-Path $repoRoot "LICENSE-APACHE") (Join-Path $stagePath "LICENSE-APACHE")
    Copy-Item -Force (Join-Path $repoRoot "LICENSE-MIT") (Join-Path $stagePath "LICENSE-MIT")

    $quickstart = @'
Veylith Alpha Testnet (Windows Prebuilt Bundle)
=================================================

NOTICE: Experimental / Unaudited Prototype
Building from source (`cargo build --workspace --release`) is strongly recommended.
Inspect the repository source code before running any prebuilt binary.
Testnet VYLT has zero monetary value; never reuse real passwords or keys.

Included Files
--------------
- veylith-node.exe       : Validator node (VeyDAG + VeilStake + HTTP/WS/P2P)
- veylith-explorer.exe   : Local read-only block explorer (http://127.0.0.1:8080)
- veylith-desktop.exe    : Native desktop GUI wallet (Dual-lane Private + Public/Exchange)
- veylith-wallet.exe     : CLI wallet and transaction builder
- veylith-sim.exe        : Deterministic protocol, proof, and 3D network simulator (--serve 127.0.0.1:8790)
- bsc-forensics.exe      : Read-only BSC snapshot forensics and proof builder
- connect-public-testnet.bat : Launch veylith-desktop connected to the live Public Alpha Testnet (https://rpc.veylith.dev:8787)
- start-alpha-testnet.bat / stop-alpha-testnet.bat : Launch & stop isolated local 2-node testnet
- start-sim-visualizer.bat : Launch 3D network and VeyDAG visualizer (http://127.0.0.1:8790)
- public-alpha-testnet-genesis.json : Public-only PQ genesis committee for permissionless --observer sync nodes
- LICENSE-APACHE / LICENSE-MIT : Dual license texts (MIT OR Apache-2.0)

Live Public Alpha Testnet (PQ-Only, 4 Hosts / 4 Validators, f = 1)
------------------------------------------------------------------
- Block Explorer : https://explorer.veylith.dev/
- Primary RPC    : https://rpc.veylith.dev:8787 (slot 0, faucet enabled, TLS 1.3 X25519MLKEM768)
- Node 2 RPC     : https://node2.veylith.dev:8787 (slot 1)
- Node 3 RPC     : https://node3.veylith.dev:8787 (slot 2)
- Node 4 RPC     : https://node4.veylith.dev:8787 (slot 3)
- Faucet Pubkey  : VYLTP0B5FBTGFF644K3GR8J7G54AQM19JRN9QGK0VFPKWS3KHWE0A9BJWFHYMN6XTC

External Observer / Sync Node
-----------------------------
veylith-node.exe --mode testnet --observer --genesis-committee .\public-alpha-testnet-genesis.json --tcp-peer 168.110.26.247:9001:d9ee338eda49fb8f9f899e6d3353973c5b71aaf8db5cdab9092de413c50ab168 --tcp-peer 168.110.39.188:9001:31a405c29b2ce97641e740f562885b3d5354772be466781ec83a16ae65d12d01 --tcp-peer 129.203.148.246:9001:b4385098bd4d12046c121d81d7b06216b55ee873cab9a92c23ff7a2d6c620623 --tcp-peer 193.123.165.151:9001:634a639bc8683aac10395aba3dcb2d081b5300560d13f640897a506ac0c55c1d --data-dir .\veylith-observer-data

Quickstart
----------
1. Verify SHA-256 of this archive against its .sha256 file.
2. Run connect-public-testnet.bat to open veylith-desktop on the live Public Alpha Testnet and claim test VYLT.
3. Or run start-alpha-testnet.bat to launch an isolated local 2-node testnet, explorer, and wallet GUI (stop with stop-alpha-testnet.bat).
4. Run start-sim-visualizer.bat to launch the interactive 3D network and VeyDAG simulator.
'@
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText((Join-Path $stagePath "QUICKSTART.txt"), ($quickstart + "`n"), $utf8NoBom)

    $archiveName = "veylith-$Tag-win64.zip"
    $archivePath = Join-Path $outPath $archiveName
    Compress-Archive -Path "$stagePath\*" -DestinationPath $archivePath -Force

    $hash = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    [System.IO.File]::WriteAllText("$archivePath.sha256", "$hash  $archiveName`n", $utf8NoBom)

    Remove-Item -Recurse -Force $stagePath

    $sizeBytes = (Get-Item $archivePath).Length
    Write-Host "Archive : $archivePath"
    Write-Host "Bytes   : $sizeBytes"
    Write-Host "SHA-256 : $hash"
}
finally {
    Pop-Location
}
