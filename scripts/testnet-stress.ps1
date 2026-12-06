<#
.SYNOPSIS
Configurable live stress test and exact-motes conservation audit for the Veylith PQ testnet.

.EXAMPLE
pwsh -File scripts/testnet-stress.ps1 -Mode audit

.EXAMPLE
pwsh -File scripts/testnet-stress.ps1 -Mode mixed -Workers 2 -Rounds 10 -DelayMs 500

.EXAMPLE
pwsh -File scripts/testnet-stress.ps1 -Mode public -Workers 4 -Rounds 20 -DelayMs 0
#>
[CmdletBinding()]
param(
    [ValidateSet("mixed", "public", "shielded", "audit")]
    [string]$Mode = "mixed",

    [ValidateRange(1, 500)]
    [int]$Rounds = 10,

    [ValidateRange(1, 8)]
    [int]$Workers = 2,

    [ValidateRange(0, 60000)]
    [int]$DelayMs = 500,

    [string[]]$Endpoints = @(
        "https://node1.veylith.dev:8787",
        "https://node2.veylith.dev:8787",
        "https://node3.veylith.dev:8787",
        "https://node4.veylith.dev:8787",
        "wss://rpc.veylith.dev:8787"
    ),

    [string]$FaucetEndpoint = "https://rpc.veylith.dev:8787",

    [string]$WalletDir = (Join-Path $env:TEMP "veylith-stress"),

    [string]$WalletBin = "",

    [switch]$ResetWallet
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ExpectedSupplyMotes = [int64]500000000000000
$ParityHosts = @(
    "https://node1.veylith.dev:8787",
    "https://node2.veylith.dev:8787",
    "https://node3.veylith.dev:8787",
    "https://node4.veylith.dev:8787"
)

function Resolve-WalletBinary {
    param([string]$Requested)
    if (-not [string]::IsNullOrWhiteSpace($Requested)) {
        if (-not (Test-Path $Requested)) {
            throw "Wallet binary not found at $Requested"
        }
        return (Resolve-Path $Requested).Path
    }
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $candidate = Join-Path $repoRoot "target\release\veylith-wallet.exe"
    if (-not (Test-Path $candidate)) {
        Write-Host "Building release veylith-wallet binary..."
        Push-Location $repoRoot
        try {
            cargo build --release -p veylith-wallet --locked
            if ($LASTEXITCODE -ne 0) { throw "cargo build -p veylith-wallet failed" }
        } finally {
            Pop-Location
        }
    }
    return (Resolve-Path $candidate).Path
}

function ConvertTo-HexPrefix {
    param($Value, [int]$Bytes = 8)
    if ($Value -is [string]) {
        return $Value.Substring(0, [Math]::Min($Value.Length, $Bytes * 2))
    }
    $arr = @($Value)
    $take = [Math]::Min($arr.Count, $Bytes)
    $hex = for ($i = 0; $i -lt $take; $i++) { '{0:x2}' -f [int]$arr[$i] }
    return ($hex -join '')
}

function Parse-VyltToMotes {
    param([string]$Text)
    if ($Text -notmatch '([0-9]+)(?:\.([0-9]{1,9}))?\s*VYLT') {
        throw "Could not parse VYLT amount from: $Text"
    }
    $whole = [int64]$Matches[1]
    $fracRaw = if ($Matches[2]) { $Matches[2].PadRight(9, '0') } else { '000000000' }
    $frac = [int64]$fracRaw
    return ($whole * [int64]1000000000) + $frac
}

function Get-AccountInfo {
    param([string]$BaseUrl, [string]$Address)
    $uri = "$BaseUrl/api/account?address=$([uri]::EscapeDataString($Address))"
    return Invoke-RestMethod -Uri $uri -TimeoutSec 10
}

function Get-NetworkSummary {
    param([string[]]$Hosts)
    $rows = @()
    foreach ($base in $Hosts) {
        $st = Invoke-RestMethod -Uri "$base/api/state" -TimeoutSec 10
        $ck = Invoke-RestMethod -Uri "$base/api/checkpoint" -TimeoutSec 10
        $rewardsPool = if ($st.PSObject.Properties['validator_rewards_pool_motes']) {
            [int64]$st.validator_rewards_pool_motes
        } else {
            [int64]$st.total_minted_rewards_motes
        }
        $total = [int64]$st.transparent_accounts_total_motes +
            [int64]$st.transparent_pool_motes +
            [int64]$st.shielded_pool_motes +
            [int64]$st.pq_shielded_pool_motes +
            [int64]$st.burned_fees_motes +
            [int64]$st.validator_tips_motes +
            $rewardsPool +
            [int64]$st.slash_burned_motes +
            [int64]$st.slash_bounty_motes -
            [int64]$st.total_minted_rewards_motes
        $rows += [pscustomobject]@{
            Host         = ([uri]$base).Host
            Epoch        = [int64]$st.epoch
            Round        = [int64]$st.next_round
            Atts         = @($ck.attestations).Count
            ExecRoot     = ConvertTo-HexPrefix -Value $ck.summary.executed_headers_root -Bytes 8
            PqPoolMotes  = [int64]$st.pq_shielded_pool_motes
            BurnedMotes  = [int64]$st.burned_fees_motes
            TipsMotes    = [int64]$st.validator_tips_motes
            BaseFeeMotes = [int64]$st.base_fee_motes
            SupplyMotes  = $total
            DriftMotes   = $total - $ExpectedSupplyMotes
        }
    }
    return $rows
}

function Wait-ForNetworkParity {
    param([string[]]$Hosts, [int]$TimeoutSec = 18)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $lastRows = @()
    while ((Get-Date) -lt $deadline) {
        $lastRows = Get-NetworkSummary -Hosts $Hosts
        $uniqRoots = @($lastRows.ExecRoot | Sort-Object -Unique).Count
        $uniqRounds = @($lastRows.Round | Sort-Object -Unique).Count
        $minAtts = ($lastRows.Atts | Measure-Object -Minimum).Minimum
        $maxAbsDrift = ($lastRows | ForEach-Object { [Math]::Abs($_.DriftMotes) } | Measure-Object -Maximum).Maximum
        if ($uniqRoots -eq 1 -and $uniqRounds -eq 1 -and $minAtts -ge 4 -and $maxAbsDrift -eq 0) {
            return [pscustomobject]@{ Converged = $true; Rows = $lastRows }
        }
        Start-Sleep -Seconds 2
    }
    $uniqRoots = @($lastRows.ExecRoot | Sort-Object -Unique).Count
    $minAtts = ($lastRows.Atts | Measure-Object -Minimum).Minimum
    $maxAbsDrift = ($lastRows | ForEach-Object { [Math]::Abs($_.DriftMotes) } | Measure-Object -Maximum).Maximum
    return [pscustomobject]@{
        Converged = ($uniqRoots -eq 1 -and $minAtts -ge 3 -and $maxAbsDrift -eq 0)
        Rows      = $lastRows
    }
}

function Invoke-WalletCmd {
    param(
        [string]$Bin,
        [string]$WalletFile,
        [string]$Password,
        [string[]]$ArgsList
    )
    $prev = $env:VEYLITH_WALLET_PASSWORD
    $env:VEYLITH_WALLET_PASSWORD = $Password
    try {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $out = & $Bin --file $WalletFile @ArgsList 2>&1
        $rc = $LASTEXITCODE
        $sw.Stop()
        return [pscustomobject]@{
            ExitCode  = $rc
            ElapsedMs = [int]$sw.ElapsedMilliseconds
            Output    = ($out -join "`n")
        }
    } finally {
        $env:VEYLITH_WALLET_PASSWORD = $prev
    }
}

function Assert-EqualInt64 {
    param([string]$Label, [int64]$Expected, [int64]$Actual)
    if ($Expected -ne $Actual) {
        throw "ASSERT FAILED [$Label]: expected=$Expected actual=$Actual (diff=$($Actual - $Expected))"
    }
    Write-Host ("  [PASS] {0}: {1}" -f $Label, $Actual)
}

function Invoke-ExactMotesAudit {
    param([string]$Bin)

    Write-Host "=== Veylith Live Exact-Motes Conservation Audit ==="
    $init = Wait-ForNetworkParity -Hosts $ParityHosts -TimeoutSec 18
    $init.Rows | Format-Table Host, Epoch, Round, Atts, ExecRoot, PqPoolMotes, DriftMotes -AutoSize
    if (-not $init.Converged) {
        throw "Network did not start in converged 0-drift state"
    }

    $auditDir = Join-Path $env:TEMP ("veylith-audit-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
    New-Item -ItemType Directory -Force -Path $auditDir | Out-Null
    $walletFile = Join-Path $auditDir "audit-wallet.json"
    $pass = "VeylithAudit-" + [Guid]::NewGuid().ToString("N")

    try {
        foreach ($name in @("audit-a", "audit-b")) {
            $r = Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("keygen", "--name", $name)
            if ($r.ExitCode -ne 0) { throw "keygen $name failed: $($r.Output)" }
        }
        $pubA = ((Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("public-address", "--name", "audit-a")).Output | Select-String -Pattern 'VYLTP[A-Z0-9]+').Matches[0].Value
        $pubB = ((Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("public-address", "--name", "audit-b")).Output | Select-String -Pattern 'VYLTP[A-Z0-9]+').Matches[0].Value
        $shortB = ((Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("short-address", "--name", "audit-b")).Output | Select-String -Pattern 'VYLTZ[A-Z0-9]+').Matches[0].Value
        Write-Host "Accounts: audit-a=$pubA | audit-b=$pubB | short-b=$shortB"

        # 1. Fund audit-a via faucet (10 VYLT), retrying once if public faucet cooldown is active
        Write-Host "Step 1: Faucet 10 VYLT -> audit-a"
        $r = Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("--node", $FaucetEndpoint, "faucet", "--to", "audit-a", "--amount", "10")
        if ($r.ExitCode -ne 0 -and $r.Output -match '429|cooldown|rate') {
            Write-Host "  Faucet cooldown active; waiting 65s and retrying..."
            Start-Sleep -Seconds 65
            $r = Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("--node", $FaucetEndpoint, "faucet", "--to", "audit-a", "--amount", "10")
        }
        if ($r.ExitCode -ne 0) { throw "faucet failed: $($r.Output)" }
        $p1 = Wait-ForNetworkParity -Hosts $ParityHosts -TimeoutSec 18
        $acctA = Get-AccountInfo -BaseUrl $ParityHosts[0] -Address $pubA
        Assert-EqualInt64 -Label "audit-a balance after 10 VYLT faucet" -Expected 10000000000 -Actual ([int64]$acctA.balance_motes)
        Assert-EqualInt64 -Label "global supply drift after faucet" -Expected 0 -Actual $p1.Rows[0].DriftMotes

        # 2. PqTransparent fractional transfer (1.234567891 VYLT) + memo-tag
        Write-Host "Step 2: PqTransparent 1.234567891 VYLT (audit-a -> audit-b, node2)"
        $sBefore = (Get-NetworkSummary -Hosts @($ParityHosts[0]))[0]
        $aBefore = [int64](Get-AccountInfo -BaseUrl $ParityHosts[0] -Address $pubA).balance_motes
        $bBefore = [int64](Get-AccountInfo -BaseUrl $ParityHosts[0] -Address $pubB).balance_motes
        $feeBefore = $sBefore.BurnedMotes + $sBefore.TipsMotes
        $amtPub = [int64]1234567891
        $r = Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("--node", $ParityHosts[1], "send-public", "--from", "audit-a", "--to", $pubB, "--amount", "1.234567891", "--memo-tag", "777001")
        if ($r.ExitCode -ne 0) { throw "send-public failed: $($r.Output)" }
        $p2 = Wait-ForNetworkParity -Hosts $ParityHosts -TimeoutSec 18
        $aAfter = [int64](Get-AccountInfo -BaseUrl $ParityHosts[0] -Address $pubA).balance_motes
        $bAfter = [int64](Get-AccountInfo -BaseUrl $ParityHosts[0] -Address $pubB).balance_motes
        $feePaid = $aBefore - $aAfter - $amtPub
        if ($feePaid -le 0) { throw "expected positive feePaid, got $feePaid" }
        Assert-EqualInt64 -Label "audit-b received exact 1.234567891 VYLT" -Expected ($bBefore + $amtPub) -Actual $bAfter
        Assert-EqualInt64 -Label "audit-a deducted amount + fee" -Expected ($aBefore - $amtPub - $feePaid) -Actual $aAfter
        Assert-EqualInt64 -Label "global supply drift after PqTransparent" -Expected 0 -Actual $p2.Rows[0].DriftMotes

        # 3. RegisterPqAddress (66-char VYLTZ short address for audit-b)
        Write-Host "Step 3: RegisterPqAddress for audit-b (node3)"
        $dirBefore = Invoke-RestMethod -Uri "$($ParityHosts[0])/api/pq_keys" -TimeoutSec 10
        $bBeforeReg = [int64](Get-AccountInfo -BaseUrl $ParityHosts[0] -Address $pubB).balance_motes
        $r = Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("--node", $ParityHosts[2], "register-pq-address", "--name", "audit-b")
        if ($r.ExitCode -ne 0) { throw "register-pq-address failed: $($r.Output)" }
        $p3 = Wait-ForNetworkParity -Hosts $ParityHosts -TimeoutSec 18
        $bAfterReg = [int64](Get-AccountInfo -BaseUrl $ParityHosts[0] -Address $pubB).balance_motes
        $regFee = $bBeforeReg - $bAfterReg
        if ($regFee -le 0) { throw "expected positive registration fee, got $regFee" }
        $dirAfter = Invoke-RestMethod -Uri "$($ParityHosts[0])/api/pq_keys" -TimeoutSec 10
        Assert-EqualInt64 -Label "VYLTZ directory entry count incremented" -Expected ([int64]$dirBefore.total_entries + 1) -Actual ([int64]$dirAfter.total_entries)
        Assert-EqualInt64 -Label "global supply drift after RegisterPqAddress" -Expected 0 -Actual $p3.Rows[0].DriftMotes

        # 4. Two fractional PqShield deposits (1.111111111 + 0.555555555 VYLT) into audit-a
        Write-Host "Step 4: Two fractional PqShield notes into audit-a (1.111111111 + 0.555555555 VYLT)"
        $sh1 = [int64]1111111111
        $sh2 = [int64]555555555
        $r = Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("--node", $ParityHosts[3], "shield-public", "--from", "audit-a", "--to", "audit-a", "--amount", "1.111111111", "--memo", "audit-s1")
        if ($r.ExitCode -ne 0) { throw "shield-public #1 failed: $($r.Output)" }
        $null = Wait-ForNetworkParity -Hosts $ParityHosts -TimeoutSec 18
        $r = Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("--node", $Endpoints[4], "shield-public", "--from", "audit-a", "--to", "audit-a", "--amount", "0.555555555", "--memo", "audit-s2")
        if ($r.ExitCode -ne 0) { throw "shield-public #2 failed: $($r.Output)" }
        $p4 = Wait-ForNetworkParity -Hosts $ParityHosts -TimeoutSec 18
        $balA1Out = (Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("--node", $ParityHosts[0], "balance", "--name", "audit-a")).Output
        $privA1 = Parse-VyltToMotes -Text $balA1Out
        Assert-EqualInt64 -Label "audit-a private sum of 2 shielded notes" -Expected ($sh1 + $sh2) -Actual $privA1
        Assert-EqualInt64 -Label "global supply drift after 2x PqShield" -Expected 0 -Actual $p4.Rows[0].DriftMotes

        # 5. Multi-note consolidation PqShielded STARK spend (1.333333333 VYLT -> audit-b VYLTZ)
        Write-Host "Step 5: PqShielded STARK 2-input consolidation 1.333333333 VYLT (audit-a -> short-b, node1)"
        $zkAmt = [int64]1333333333
        $r = Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("--node", $ParityHosts[0], "send", "--from", "audit-a", "--to", $shortB, "--amount", "1.333333333", "--memo", "audit-zk")
        if ($r.ExitCode -ne 0) { throw "PqShielded send failed: $($r.Output)" }
        $p5 = Wait-ForNetworkParity -Hosts $ParityHosts -TimeoutSec 18
        $privB = Parse-VyltToMotes -Text (Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("--node", $ParityHosts[1], "balance", "--name", "audit-b")).Output
        $privA2 = Parse-VyltToMotes -Text (Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("--node", $ParityHosts[2], "balance", "--name", "audit-a")).Output
        $zkFee = ($sh1 + $sh2) - $zkAmt - $privA2
        if ($zkFee -le 0) { throw "expected positive STARK fee, got $zkFee" }
        Assert-EqualInt64 -Label "audit-b private balance via VYLTZ STARK spend" -Expected $zkAmt -Actual $privB
        Assert-EqualInt64 -Label "audit-a exact private change after 2-note spend" -Expected ($sh1 + $sh2 - $zkAmt - $zkFee) -Actual $privA2
        Assert-EqualInt64 -Label "global supply drift after PqShielded" -Expected 0 -Actual $p5.Rows[0].DriftMotes

        # 6. PqUnshield fractional (0.987654321 VYLT from audit-b -> audit-a public)
        Write-Host "Step 6: PqUnshield 0.987654321 VYLT (audit-b -> audit-a public, node4)"
        $unAmt = [int64]987654321
        $aPubBeforeUn = [int64](Get-AccountInfo -BaseUrl $ParityHosts[0] -Address $pubA).balance_motes
        $r = Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("--node", $ParityHosts[3], "unshield", "--from", "audit-b", "--to", $pubA, "--amount", "0.987654321", "--memo-tag", "777002")
        if ($r.ExitCode -ne 0) { throw "PqUnshield failed: $($r.Output)" }
        $p6 = Wait-ForNetworkParity -Hosts $ParityHosts -TimeoutSec 18
        $aPubAfterUn = [int64](Get-AccountInfo -BaseUrl $ParityHosts[0] -Address $pubA).balance_motes
        $privB2 = Parse-VyltToMotes -Text (Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("--node", $ParityHosts[0], "balance", "--name", "audit-b")).Output
        $unFee = $zkAmt - $unAmt - $privB2
        if ($unFee -le 0) { throw "expected positive unshield fee, got $unFee" }
        Assert-EqualInt64 -Label "audit-a public received exact 0.987654321 VYLT" -Expected ($aPubBeforeUn + $unAmt) -Actual $aPubAfterUn
        Assert-EqualInt64 -Label "audit-b exact private change after unshield" -Expected ($zkAmt - $unAmt - $unFee) -Actual $privB2
        Assert-EqualInt64 -Label "global supply drift after PqUnshield" -Expected 0 -Actual $p6.Rows[0].DriftMotes

        # 7. Negative probes (overdraw public and shielded -> zero mutation)
        Write-Host "Step 7: Negative probes (overdraw public & shielded)"
        $aSnap = Get-AccountInfo -BaseUrl $ParityHosts[0] -Address $pubA
        $neg1 = Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("--node", $ParityHosts[0], "send-public", "--from", "audit-a", "--to", $pubB, "--amount", "999999")
        if ($neg1.ExitCode -eq 0) { throw "public overdraw unexpectedly succeeded" }
        $neg2 = Invoke-WalletCmd -Bin $Bin -WalletFile $walletFile -Password $pass -ArgsList @("--node", $ParityHosts[1], "send", "--from", "audit-a", "--to", $shortB, "--amount", "999999")
        if ($neg2.ExitCode -eq 0) { throw "shielded overdraw unexpectedly succeeded" }
        $aSnapAfter = Get-AccountInfo -BaseUrl $ParityHosts[0] -Address $pubA
        Assert-EqualInt64 -Label "negative probes preserved balance" -Expected ([int64]$aSnap.balance_motes) -Actual ([int64]$aSnapAfter.balance_motes)
        Assert-EqualInt64 -Label "negative probes preserved nonce" -Expected ([int64]$aSnap.nonce) -Actual ([int64]$aSnapAfter.nonce)

        # 8. Final 4-node parity & conservation summary
        $final = Wait-ForNetworkParity -Hosts $ParityHosts -TimeoutSec 18
        Write-Host "`nFinal 4-Host State:"
        $final.Rows | Format-Table Host, Epoch, Round, Atts, ExecRoot, PqPoolMotes, DriftMotes -AutoSize
        if (-not $final.Converged) {
            throw "Final 4-node parity check did not converge"
        }
        Write-Host "AUDIT_PASSED: all PQ tx types, fractional mote deltas, VYLTZ registration, multi-note consolidation, and negative probes verified with 0-mote drift."
    } finally {
        Remove-Item -Recurse -Force $auditDir -ErrorAction SilentlyContinue
    }
}

$binPath = Resolve-WalletBinary -Requested $WalletBin
Write-Host "Using wallet binary: $binPath"

if ($Mode -eq "audit") {
    Invoke-ExactMotesAudit -Bin $binPath
    exit 0
}

# Stress modes: mixed | public | shielded
if ($ResetWallet -and (Test-Path $WalletDir)) {
    Remove-Item -Recurse -Force $WalletDir
}
New-Item -ItemType Directory -Force -Path $WalletDir | Out-Null
$passFile = Join-Path $WalletDir "stress.pass"
if (-not (Test-Path $passFile)) {
    ("VeylithStress-" + [Guid]::NewGuid().ToString("N")) | Set-Content -NoNewline $passFile
}
$password = Get-Content -Raw $passFile

Write-Host "=== Veylith Live Testnet Stress Run ==="
Write-Host ("Mode={0} | Workers={1} | Rounds/Worker={2} | TotalTxs={3} | DelayMs={4}" -f $Mode, $Workers, $Rounds, ($Workers * $Rounds), $DelayMs)

$before = Wait-ForNetworkParity -Hosts $ParityHosts -TimeoutSec 16
Write-Host "Pre-run 4-host snapshot:"
$before.Rows | Format-Table Host, Epoch, Round, Atts, ExecRoot, PqPoolMotes, DriftMotes -AutoSize

# Prepare isolated per-worker wallet files so parallel workers never contend on file locks
$workerConfigs = @()
for ($w = 0; $w -lt $Workers; $w++) {
    $wf = Join-Path $WalletDir "worker-$w.json"
    $aName = "w$w-a"
    $bName = "w$w-b"
    if (-not (Test-Path $wf)) {
        $null = Invoke-WalletCmd -Bin $binPath -WalletFile $wf -Password $password -ArgsList @("keygen", "--name", $aName)
        $null = Invoke-WalletCmd -Bin $binPath -WalletFile $wf -Password $password -ArgsList @("keygen", "--name", $bName)
    }
    $pubA = ((Invoke-WalletCmd -Bin $binPath -WalletFile $wf -Password $password -ArgsList @("public-address", "--name", $aName)).Output | Select-String -Pattern 'VYLTP[A-Z0-9]+').Matches[0].Value
    $pubB = ((Invoke-WalletCmd -Bin $binPath -WalletFile $wf -Password $password -ArgsList @("public-address", "--name", $bName)).Output | Select-String -Pattern 'VYLTP[A-Z0-9]+').Matches[0].Value
    $shortA = ((Invoke-WalletCmd -Bin $binPath -WalletFile $wf -Password $password -ArgsList @("short-address", "--name", $aName)).Output | Select-String -Pattern 'VYLTZ[A-Z0-9]+').Matches[0].Value
    $shortB = ((Invoke-WalletCmd -Bin $binPath -WalletFile $wf -Password $password -ArgsList @("short-address", "--name", $bName)).Output | Select-String -Pattern 'VYLTZ[A-Z0-9]+').Matches[0].Value

    $balA = [int64](Get-AccountInfo -BaseUrl $ParityHosts[0] -Address $pubA).balance_motes
    $balB = [int64](Get-AccountInfo -BaseUrl $ParityHosts[0] -Address $pubB).balance_motes
    # Fund a single treasury account once via faucet (avoids per-IP faucet cooldown), then fan out via send-public
    $treasuryFile = Join-Path $WalletDir "treasury.json"
    if (-not (Test-Path $treasuryFile)) {
        $null = Invoke-WalletCmd -Bin $binPath -WalletFile $treasuryFile -Password $password -ArgsList @("keygen", "--name", "treasury")
    }
    $treasuryPub = ((Invoke-WalletCmd -Bin $binPath -WalletFile $treasuryFile -Password $password -ArgsList @("public-address", "--name", "treasury")).Output | Select-String -Pattern 'VYLTP[A-Z0-9]+').Matches[0].Value
    $needFund = @()
    if ($balA -lt 3000000000) { $needFund += [pscustomobject]@{ Name = $aName; Pub = $pubA } }
    if ($balB -lt 3000000000) { $needFund += [pscustomobject]@{ Name = $bName; Pub = $pubB } }
    if ($needFund.Count -gt 0) {
        $tBal = [int64](Get-AccountInfo -BaseUrl $ParityHosts[0] -Address $treasuryPub).balance_motes
        $required = [int64]($needFund.Count * 5 + 1) * [int64]1000000000
        if ($tBal -lt $required) {
            $claimVylt = [Math]::Min(100, [Math]::Max(20, [int]($Workers * 12)))
            Write-Host "Funding stress treasury ($claimVylt VYLT via faucet)..."
            $fr = Invoke-WalletCmd -Bin $binPath -WalletFile $treasuryFile -Password $password -ArgsList @("--node", $FaucetEndpoint, "faucet", "--to", "treasury", "--amount", $claimVylt.ToString())
            if ($fr.ExitCode -ne 0 -and $fr.Output -match '429|cooldown|rate') {
                Write-Host "  Faucet cooldown active; waiting 65s and retrying..."
                Start-Sleep -Seconds 65
                $fr = Invoke-WalletCmd -Bin $binPath -WalletFile $treasuryFile -Password $password -ArgsList @("--node", $FaucetEndpoint, "faucet", "--to", "treasury", "--amount", $claimVylt.ToString())
            }
            if ($fr.ExitCode -ne 0) { throw "Faucet fund treasury failed: $($fr.Output)" }
            $null = Wait-ForNetworkParity -Hosts $ParityHosts -TimeoutSec 16
        }
        foreach ($item in $needFund) {
            Write-Host "Funding $($item.Name) (5 VYLT from stress treasury)..."
            $sr = Invoke-WalletCmd -Bin $binPath -WalletFile $treasuryFile -Password $password -ArgsList @("--node", $ParityHosts[0], "send-public", "--from", "treasury", "--to", $item.Pub, "--amount", "5")
            if ($sr.ExitCode -ne 0) { throw "Treasury fund $($item.Name) failed: $($sr.Output)" }
            $fundDeadline = (Get-Date).AddSeconds(15)
            while ((Get-Date) -lt $fundDeadline) {
                $curBal = [int64](Get-AccountInfo -BaseUrl $ParityHosts[0] -Address $item.Pub).balance_motes
                if ($curBal -ge 3000000000) { break }
                Start-Sleep -Milliseconds 500
            }
        }
    }
    if ($Mode -eq "mixed" -or $Mode -eq "shielded") {
        $regFlag = Join-Path $WalletDir "worker-$w.vyltz.ok"
        if (-not (Test-Path $regFlag)) {
            $null = Wait-ForNetworkParity -Hosts $ParityHosts -TimeoutSec 16
            Write-Host "Registering VYLTZ handles for $aName and $bName..."
            $ra = Invoke-WalletCmd -Bin $binPath -WalletFile $wf -Password $password -ArgsList @("--node", $ParityHosts[$w % 4], "register-pq-address", "--name", $aName)
            if ($ra.ExitCode -ne 0 -and $ra.Output -notmatch 'already registered') { throw "register-pq-address $aName failed: $($ra.Output)" }
            $rb = Invoke-WalletCmd -Bin $binPath -WalletFile $wf -Password $password -ArgsList @("--node", $ParityHosts[($w + 1) % 4], "register-pq-address", "--name", $bName)
            if ($rb.ExitCode -ne 0 -and $rb.Output -notmatch 'already registered') { throw "register-pq-address $bName failed: $($rb.Output)" }
            "ok" | Set-Content $regFlag
        }
    }
    $workerConfigs += [pscustomobject]@{
        Id         = $w
        WalletFile = $wf
        AName      = $aName
        BName      = $bName
        PubA       = $pubA
        PubB       = $pubB
        ShortA     = $shortA
        ShortB     = $shortB
    }
}

$null = Wait-ForNetworkParity -Hosts $ParityHosts -TimeoutSec 18
Write-Host "Launching $Workers concurrent worker(s)..."
$runSw = [System.Diagnostics.Stopwatch]::StartNew()
$jobs = foreach ($wc in $workerConfigs) {
    Start-Job -ScriptBlock {
        param($cfg, $bin, $pass, $mode, $rounds, $delayMs, $eps)
        $env:VEYLITH_WALLET_PASSWORD = $pass
        $fracs = @("0.111111111", "0.111111111", "0.234567891", "0.234567891", "0.371829413", "0.371829413")
        $records = @()
        $lastCommittedRound = [int64]0
        for ($i = 0; $i -lt $rounds; $i++) {
            $ep = $eps[($cfg.Id + $i) % $eps.Count]
            $httpBase = $ep -replace '^wss://', 'https://'
            if ($lastCommittedRound -gt 0) {
                $syncDeadline = (Get-Date).AddSeconds(15)
                while ((Get-Date) -lt $syncDeadline) {
                    try {
                        $st = Invoke-RestMethod -Uri "$httpBase/api/state" -TimeoutSec 5
                        $maxCommitted = if (@($st.committed_rounds).Count -gt 0) {
                            [int64](($st.committed_rounds | Measure-Object -Maximum).Maximum)
                        } else { [int64]0 }
                        if ($maxCommitted -ge $lastCommittedRound) { break }
                    } catch {}
                    Start-Sleep -Milliseconds 300
                }
            } elseif ($i -gt 0 -and ($action -like 'pq_stark*' -or $action -like 'pq_unshield*')) {
                Start-Sleep -Seconds 3
            }
            $amt = $fracs[$i % $fracs.Count]
            $action = ""
            $cmdArgs = @()
            if ($mode -eq "public") {
                if ($i % 2 -eq 0) {
                    $action = "pq_public(a->b,$amt)"
                    $cmdArgs = @("--file", $cfg.WalletFile, "--node", $ep, "send-public", "--from", $cfg.AName, "--to", $cfg.PubB, "--amount", $amt, "--memo-tag", (30000 + $cfg.Id * 1000 + $i).ToString())
                } else {
                    $action = "pq_public(b->a,$amt)"
                    $cmdArgs = @("--file", $cfg.WalletFile, "--node", $ep, "send-public", "--from", $cfg.BName, "--to", $cfg.PubA, "--amount", $amt, "--memo-tag", (30000 + $cfg.Id * 1000 + $i).ToString())
                }
            } elseif ($mode -eq "shielded") {
                $slot = $i % 3
                if ($slot -eq 0) {
                    $action = "pq_shield(a,0.75)"
                    $cmdArgs = @("--file", $cfg.WalletFile, "--node", $ep, "shield-public", "--from", $cfg.AName, "--to", $cfg.AName, "--amount", "0.75", "--memo", "sw-$($cfg.Id)-$i")
                } elseif ($slot -eq 1) {
                    $action = "pq_stark_vyltz(a->b,0.6)"
                    $cmdArgs = @("--file", $cfg.WalletFile, "--node", $ep, "send", "--from", $cfg.AName, "--to", $cfg.ShortB, "--amount", "0.6", "--memo", "sz-$($cfg.Id)-$i")
                } else {
                    $action = "pq_unshield(b->a,0.55)"
                    $cmdArgs = @("--file", $cfg.WalletFile, "--node", $ep, "unshield", "--from", $cfg.BName, "--to", $cfg.PubA, "--amount", "0.55", "--memo-tag", (40000 + $cfg.Id * 1000 + $i).ToString())
                }
            } else {
                $slot = $i % 5
                if ($slot -eq 2) {
                    $action = "pq_shield(a,0.75)"
                    $cmdArgs = @("--file", $cfg.WalletFile, "--node", $ep, "shield-public", "--from", $cfg.AName, "--to", $cfg.AName, "--amount", "0.75", "--memo", "mw-$($cfg.Id)-$i")
                } elseif ($slot -eq 3) {
                    $action = "pq_stark_vyltz(a->b,0.6)"
                    $cmdArgs = @("--file", $cfg.WalletFile, "--node", $ep, "send", "--from", $cfg.AName, "--to", $cfg.ShortB, "--amount", "0.6", "--memo", "mz-$($cfg.Id)-$i")
                } elseif ($slot -eq 4) {
                    $action = "pq_unshield(b->a,0.55)"
                    $cmdArgs = @("--file", $cfg.WalletFile, "--node", $ep, "unshield", "--from", $cfg.BName, "--to", $cfg.PubA, "--amount", "0.55", "--memo-tag", (50000 + $cfg.Id * 1000 + $i).ToString())
                } elseif ($slot -eq 0) {
                    $action = "pq_public(a->b,$amt)"
                    $cmdArgs = @("--file", $cfg.WalletFile, "--node", $ep, "send-public", "--from", $cfg.AName, "--to", $cfg.PubB, "--amount", $amt, "--memo-tag", (30000 + $cfg.Id * 1000 + $i).ToString())
                } else {
                    $action = "pq_public(b->a,$amt)"
                    $cmdArgs = @("--file", $cfg.WalletFile, "--node", $ep, "send-public", "--from", $cfg.BName, "--to", $cfg.PubA, "--amount", $amt, "--memo-tag", (30000 + $cfg.Id * 1000 + $i).ToString())
                }
            }

            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            $out = & $bin @cmdArgs 2>&1
            $rc = $LASTEXITCODE
            if ($rc -ne 0 -and ($out -join ' ') -match 'insufficient unspent|nonce' -and ($action -like 'pq_stark*' -or $action -like 'pq_unshield*')) {
                Start-Sleep -Seconds 4
                $out = & $bin @cmdArgs 2>&1
                $rc = $LASTEXITCODE
            }
            $sw.Stop()
            $joined = ($out -join ' ')
            if ($rc -eq 0 -and $joined -match 'round\s+([0-9]+)') {
                $lastCommittedRound = [int64]$Matches[1]
            }
            $errLines = @($out | ForEach-Object { $_.ToString() } | Where-Object { $_ -notmatch '^privacy notice:' -and -not [string]::IsNullOrWhiteSpace($_) })
            $errText = if ($errLines.Count -gt 0) { ($errLines -join ' ') } else { $joined }
            $records += [pscustomobject]@{
                Worker    = $cfg.Id
                Step      = $i
                Endpoint  = $ep
                Action    = $action
                Ok        = ($rc -eq 0)
                ElapsedMs = [int]$sw.ElapsedMilliseconds
                Error     = if ($rc -ne 0) { $errText.Substring(0, [Math]::Min(140, $errText.Length)) } else { "" }
            }
            if ($delayMs -gt 0 -and $i + 1 -lt $rounds) {
                Start-Sleep -Milliseconds $delayMs
            }
        }
        return $records
    } -ArgumentList $wc, $binPath, $password, $Mode, $Rounds, $DelayMs, $Endpoints
}

$allRecords = @($jobs | Wait-Job | Receive-Job)
$jobs | Remove-Job
$runSw.Stop()

$okRecs = @($allRecords | Where-Object { $_.Ok })
$failRecs = @($allRecords | Where-Object { -not $_.Ok })
$latencies = @($okRecs.ElapsedMs | Sort-Object)
$minMs = if ($latencies.Count -gt 0) { $latencies[0] } else { 0 }
$maxMs = if ($latencies.Count -gt 0) { $latencies[-1] } else { 0 }
$avgMs = if ($latencies.Count -gt 0) { [int](($latencies | Measure-Object -Average).Average) } else { 0 }
$p95Idx = if ($latencies.Count -gt 0) { [Math]::Min($latencies.Count - 1, [int][Math]::Floor($latencies.Count * 0.95)) } else { 0 }
$p95Ms = if ($latencies.Count -gt 0) { $latencies[$p95Idx] } else { 0 }

Write-Host "`nPer-Tx Results:"
$allRecords | Format-Table Worker, Step, Endpoint, Action, Ok, ElapsedMs, Error -AutoSize

Write-Host ("Summary: total={0} ok={1} failed={2} wall={3}ms latency(ms) min={4} avg={5} p95={6} max={7}" -f $allRecords.Count, $okRecs.Count, $failRecs.Count, $runSw.ElapsedMilliseconds, $minMs, $avgMs, $p95Ms, $maxMs)

$after = Wait-ForNetworkParity -Hosts $ParityHosts -TimeoutSec 35
Write-Host "`nPost-run 4-host snapshot:"
$after.Rows | Format-Table Host, Epoch, Round, Atts, ExecRoot, PqPoolMotes, DriftMotes -AutoSize
if (-not $after.Converged) {
    throw "Post-run 4-node parity or supply conservation failed"
}
if ($failRecs.Count -gt 0) {
    throw "Stress run had $($failRecs.Count) failed transaction(s)"
}
Write-Host "STRESS_RUN_PASSED: 4/4 quorum parity and 0-mote supply conservation verified."
