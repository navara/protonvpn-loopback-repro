#Requires -Version 7.6
#Requires -RunAsAdministrator
# Tests whether WFP filters added in ProtonVPN's order (blocks first, loopback permits later), or removed one by one, end loopback connections, which sockets
# they hit, and whether one transaction prevents it.
# Start it elevated, as its own process:  pwsh -NoProfile -File .\wfp-repro.ps1 -Short
# It uses ProtonVPN's own filter library. All filters belong to a dynamic session: Windows removes them when a round ends, also after a crash.
# The blocks match only TCP connections TO the few random ports of this script, so other programs keep working. The permits cover loopback traffic only.
# Kinds: v4 (IPv4 socket), dual (IPv6 socket to 127.0.0.1, the .NET default), v6 (::1), slow (like dual, but it sends only every 80 ms),
#        write (like dual, but the client keeps writing without waiting for an answer, like the PingPlotter GUI).
# -Short runs only what shows the fault and the fix, in about 2 minutes. -ProtonFolder names the folder of another ProtonVPN version.
# -RealConnect adds a last step without test filters: YOU connect ProtonVPN and the script records what happens to its own loopback connections.
# A real connect hits the whole PC, as always: it can end the PingPlotter GUI and leave AdGuard passing no traffic until it is restarted. Off by default.
param([int]$Rounds = 5, [switch]$Short, [switch]$RealConnect,
    [string]$ProtonFolder = 'C:\Program Files\Proton\VPN\v5.1.10', [string]$OutFolder = "$PSScriptRoot\wfp-output")
$ErrorActionPreference = 'Stop'
$null = New-Item -ItemType Directory -Force $OutFolder
[Environment]::CurrentDirectory = $ProtonFolder   # the library loads Resources\ProtonVPN.IPFilter.dll by a relative path
Add-Type -Path "$ProtonFolder\ProtonVPN.NetworkFilter.dll"
Add-Type -TypeDefinition @'
using System; using System.Diagnostics; using System.IO; using System.Net; using System.Net.Sockets; using System.Threading;
public sealed class LoopbackPair : IDisposable {
    static readonly Stopwatch clock = Stopwatch.StartNew();
    public static double Now { get { return clock.Elapsed.TotalMilliseconds; } }
    public readonly string Kind; public readonly int Port;
    // Existing connection
    public volatile string Error; public double ErrorAt; double last = Now, maxPause;
    // New connections, one after the other
    public volatile string NewError; public int Attempts, Failures; public double FirstFailure, LastFailure; double slowest, trying;
    readonly IPAddress address; readonly TcpListener listener; readonly Socket client, server; readonly int interval;
    volatile bool stop; volatile string step = "";
    public double LastTrip { get { return Volatile.Read(ref last); } }
    public double MaxPause { get { return Volatile.Read(ref maxPause); } }
    public double Slowest { get { return Volatile.Read(ref slowest); } }
    public double Hanging { get { double t = Volatile.Read(ref trying); return t == 0 ? 0 : Now - t; } }

    public LoopbackPair(string kind) {
        Kind = kind; interval = kind == "slow" ? 80 : 5; address = kind == "v6" ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        listener = new TcpListener(address, 0); listener.Start(); Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        client = NewSocket(); client.Connect(address, Port); server = listener.AcceptSocket(); client.NoDelay = server.NoDelay = true;
        if (kind == "write") { Start(Drain); Start(Write); } else Start(Exchange);
        Start(Accept); if (TestsNew) Start(Connect);
    }
    public bool TestsNew { get { return Kind != "slow" && Kind != "write"; } }
    static void Start(ThreadStart run) { new Thread(run) { IsBackground = true }.Start(); }
    Socket NewSocket() {
        if (Kind == "dual" || Kind == "slow" || Kind == "write") return new Socket(SocketType.Stream, ProtocolType.Tcp);
        return new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
    }
    static string Describe(Exception e) {
        var s = e as SocketException; return s != null ? "error " + s.ErrorCode : e is EndOfStreamException ? "closed" : e.GetType().Name;
    }
    static void Receive(Socket s, byte[] b) { if (s.Receive(b) == 0) throw new EndOfStreamException(); }
    void Exchange() {
        var b = new byte[1];
        try {
            while (!stop) {
                double begin = Now;
                step = "client send"; client.Send(b); step = "server receive"; Receive(server, b);
                step = "server send"; server.Send(b); step = "client receive"; Receive(client, b);
                double now = Now; if (now - begin > MaxPause) Volatile.Write(ref maxPause, now - begin);
                Volatile.Write(ref last, now); Thread.Sleep(interval);
            }
        } catch (Exception e) { if (!stop) { ErrorAt = Now; Error = Describe(e) + " at " + step; } }
    }
    void Fail(Exception e, string where) { if (!stop && Error == null) { ErrorAt = Now; Error = Describe(e) + " at " + where; } }
    void Write() { var b = new byte[1]; try { while (!stop) { client.Send(b); Thread.Sleep(interval); } } catch (Exception e) { Fail(e, "client send"); } }
    void Drain() {
        var b = new byte[64];
        try {
            while (!stop) {
                Receive(server, b); double now = Now; if (now - LastTrip > MaxPause) Volatile.Write(ref maxPause, now - LastTrip);
                Volatile.Write(ref last, now);
            }
        } catch (Exception) { }   // the client side decides: it is the one that logs 10053 in reality
    }
    void Accept() { while (!stop) try { listener.AcceptSocket().Dispose(); } catch (Exception) { if (!stop) Thread.Sleep(1); } }
    void Connect() {
        while (!stop) {
            double begin = Now; Volatile.Write(ref trying, begin);
            try {
                using (var s = NewSocket()) { s.LingerState = new LingerOption(true, 0); s.Connect(address, Port); }   // no TIME_WAIT, saves ports
                if (Now - begin > Slowest) Volatile.Write(ref slowest, Now - begin);
            } catch (Exception e) {
                if (stop) return;
                LastFailure = Now; if (Failures++ == 0) FirstFailure = LastFailure; NewError = Describe(e);
            }
            Volatile.Write(ref trying, 0); Attempts++; Thread.Sleep(10);
        }
    }
    public void ResetTimes() { Volatile.Write(ref maxPause, 0); Volatile.Write(ref slowest, 0); }
    public void Dispose() { stop = true; client.Dispose(); server.Dispose(); listener.Stop(); }
}
'@

$name = [ProtonVPN.NetworkFilter.DisplayData]::new('WFP repro', 'Test filters of wfp-repro.ps1')
$netsh = "$env:SystemRoot\System32\netsh.exe"
$script:failedRounds = 0; $script:closeFailed = $false; $script:pairsTotal = 0; $script:permitFirst = 0; $script:savedPorts = @()

# One result object for a pair, times in ms after $Start.
function Get-Result($Pair, [double]$Start) {
    $now = [LoopbackPair]::Now
    $existing, $ms = if ($Pair.Error) { "ENDED, $($Pair.Error), after", ($Pair.ErrorAt - $Start) }
        elseif ($now - $Pair.LastTrip -gt 300) { 'STALLED to the end, for', ($now - $Pair.LastTrip) }
        elseif ($Pair.MaxPause -gt 100) { 'paused, went on, longest pause', $Pair.MaxPause }
        else { 'ran on, longest pause', $Pair.MaxPause }
    $new, $newMs = if (-not $Pair.TestsNew) { 'not tested', 0 }
        elseif ($Pair.Failures) { "FAILED, $($Pair.NewError), from-to", @(($Pair.FirstFailure - $Start), ($Pair.LastFailure - $Start)) }
        elseif ($Pair.Hanging -gt 300) { 'HANGING to the end, for', $Pair.Hanging }
        else { 'connected, slowest', $Pair.Slowest }
    [pscustomobject]@{ Kind = $Pair.Kind; Existing = $existing; Ms = $ms; New = $new; NewMs = $newMs; Attempts = $Pair.Attempts; Failures = $Pair.Failures }
}

function Format-Range($Values) { $m = $Values | Measure-Object -Minimum -Maximum; '{0:0}-{1:0} ms' -f $m.Minimum, $m.Maximum }

function Write-Results($Results) {
    foreach ($kind in $kinds) {
        $rows = @($Results | Where-Object Kind -EQ $kind)
        foreach ($part in @('Existing', 'Ms'), @('New', 'NewMs')) {
            if ($part[0] -eq 'New' -and $kind -in 'slow', 'write') { continue }
            $text = @($rows | Group-Object $part[0] | ForEach-Object { "$($_.Count)x $($_.Name) $(Format-Range $_.Group.($part[1]))" }) -join '; '
            if ($part[0] -eq 'New') {
                $text += " ($(($rows | Measure-Object Failures -Sum).Sum) of $(($rows | Measure-Object Attempts -Sum).Sum) attempts failed)"
            }
            Write-Host ('    {0,-5} {1,-9} {2}' -f $kind, "$($part[0].ToLower()):", $text)
        }
    }
}

function Save-Filters([string]$File) { Remove-Item $File -ErrorAction Ignore; $null = & $netsh wfp show filters "file=$File" verbose=on }

# Saves Windows' own list of dropped packets and prints which filter dropped traffic of the given ports. Names come from the filter lists saved before.
function Write-Drops([string]$Id, [int[]]$Ports, [int]$Seconds) {
    try {
        $file = "$OutFolder\$Id-events.xml"
        Remove-Item $file -ErrorAction Ignore; $null = & $netsh wfp show netevents "file=$file" "timewindow=$Seconds"
        $names = @{}
        foreach ($list in Get-ChildItem $OutFolder -Filter "$Id-filters*.xml") {
            foreach ($item in ([xml](Get-Content -Raw $list)).SelectNodes('//item[filterId]')) {
                $names[$item.SelectSingleNode('filterId').InnerText] = "'$($item.displayData.name)' $($item.action.type)"
            }
        }
        $all = @(([xml](Get-Content -Raw $file)).SelectNodes('//item[header]'))
        $lines = @(foreach ($item in $all) {
            $port = @($item.header.localPort, $item.header.remotePort).Where({ $_ -in $Ports })[0]
            if (-not $port) { continue }
            $filter = "$($item.SelectSingleNode('.//filterId')?.InnerText)"
            "port $port $($item.type), filter $filter $($names[$filter] ?? 'not in the saved lists')"
        })
        Write-Host "    Windows recorded $($lines.Count) events for these ports ($($all.Count) for all programs, $($names.Count) filters listed)"
        $lines | Group-Object | ForEach-Object { Write-Host "      $($_.Count)x $($_.Name)" }
        Write-Host "    Saved in $OutFolder (private data inside: addresses, program paths)"
    } catch { Write-Host "    Windows' event or filter list could not be read, the test itself is not affected: $($_.Exception.Message)" }
}

# Runs one round and returns one result per socket kind.
function Test-Round([string]$Id, [string]$Mode, [string[]]$Layers, [string]$Action, [int]$Gap, [int]$MaxWait, [bool]$SaveState) {
    $session = [ProtonVPN.NetworkFilter.Session]::Dynamic()
    $pairs = [Collections.Generic.List[object]]::new()
    try {
        $provider = [ProtonVPN.NetworkFilter.IpFilter]::Create($session, $name, $false, [guid]::NewGuid())
        $sublayer = $provider.CreateSublayer($name, 1002, $false, [guid]::NewGuid())
        foreach ($kind in $kinds) { $pairs.Add([LoopbackPair]::new($kind)) }
        $addBlocks = {
            foreach ($layer in $Layers) { foreach ($pair in $pairs) { $sublayer.CreateRemoteTcpPortFilter($name, $Action, $layer, 1, $pair.Port, $false) } }
        }
        $addPermits = { foreach ($layer in $Layers) { $sublayer.CreateLoopbackFilter($name, 'HardPermit', $layer, 2, $false) } }
        if ($Mode -like 'Removal*') {
            $session.StartTransaction(); $blocks = @(& $addBlocks); $permits = @(& $addPermits); $session.CommitTransaction()
            $listed = @($sublayer.GetFilters())
            for ($i = 0; $i -lt $blocks.Count; $i++) {
                $permit = $permits[[math]::Floor($i / $pairs.Count)]; $script:pairsTotal++
                if ([array]::IndexOf($listed, $permit) -lt [array]::IndexOf($listed, $blocks[$i])) { $script:permitFirst++ }
            }
        }
        Start-Sleep -Milliseconds 250
        foreach ($pair in $pairs) {
            if ($pair.Error -or $pair.Failures) { throw "$($pair.Kind) failed before the test began: existing '$($pair.Error)', new '$($pair.NewError)'" }
            $pair.ResetTimes()
        }

        $start = [LoopbackPair]::Now
        if ($Mode -in 'Transaction', 'RemovalTransaction') { $session.StartTransaction() }
        if ($Mode -eq 'PermitFirst') { $null = & $addPermits }
        if ($Mode -like 'Removal*') { $sublayer.DestroyAllFilters() } elseif ($Mode -ne 'None') { $null = & $addBlocks }
        if ($Gap) { Start-Sleep -Milliseconds $Gap }
        if ($Mode -in 'OneByOne', 'Transaction') { $null = & $addPermits }
        if ($Mode -in 'Transaction', 'RemovalTransaction') { $session.CommitTransaction() }
        $end = [LoopbackPair]::Now
        # The library does not report a failed deletion, which would look like a clean result.
        if ($Mode -like 'Removal*' -and $sublayer.GetFilterCount()) { throw "$($sublayer.GetFilterCount()) filters are still there after the removal" }

        # At least 0.6 s, longer while something stands still, because it may go on or end later.
        do {
            Start-Sleep -Milliseconds 50; $now = [LoopbackPair]::Now
            $waiting = @($pairs | Where-Object { (-not $_.Error -and $now - $_.LastTrip -gt 300) -or $_.Hanging -gt 300 })
        } while ($now - $end -lt 600 -or ($waiting -and $now - $end -lt $MaxWait))
        foreach ($pair in $pairs) { Get-Result $pair $start | Add-Member Change ($end - $start) -PassThru }
        if ($SaveState) { Save-Filters "$OutFolder\$Id-filters.xml"; $script:savedPorts = $pairs.Port }
    } finally {
        try { $session.Close() } catch { $script:closeFailed = $true; Write-Host "The filter session could not be closed: $($_.Exception.Message)" }
        foreach ($pair in $pairs) { $pair.Dispose() }
    }
}

# Runs the rounds of one case and prints them. The results are kept in $all.
function Test-Case([string]$Id, [string]$Title, [int]$Count, [string]$Mode, [string[]]$Layers, [string]$Action = 'SoftBlock', [int]$Gap = 0) {
    $results = @(for ($i = 1; $i -le $Count; $i++) {
        $long = $Id -eq 'C3' -and $i -eq $Count
        try { Test-Round $Id $Mode $Layers $Action $Gap ($long ? 20000 : 3000) $long }
        catch { $script:failedRounds++; Write-Host "$Id round $i FAILED: $($_.Exception.Message)" }
        if ($script:closeFailed) { Write-Host 'STOPPED. CLOSE THIS WINDOW NOW: that removes the test filters.'; exit 1 }
    })
    if (-not $results) { Write-Host "$Id gave no result at all, STOPPED. All test filters are removed."; exit 1 }
    $all[$Id] = $results
    Write-Host "`n$Id  $Title$(if ($Mode -ne 'None') { ", filter change took $(Format-Range $results.Change)" })"
    Write-Results $results
    if ($Id -eq 'C3') { Write-Drops $Id $script:savedPorts 60 }
}

# Verdict for one socket kind and one property, from all rounds of C0, C5, C3 and C4.
function Get-Verdict([string]$Kind, [string]$Property) {
    $free, $permitted, $soft, $hard = foreach ($id in 'C0', 'C5', 'C3', 'C4') { , @(($all[$id] | Where-Object Kind -EQ $Kind).$Property -replace '[, ].*') }
    if (@($free -notmatch '^(ran|connected)$')) { return 'NO, it fails without any filter: ignore it' }
    if (@($permitted -notmatch '^(ran|connected)$')) { return 'NO, the loopback permit does not protect it even when added first: ignore T1 and T2' }
    $softText = @($soft | Select-Object -Unique) -join '/'; $hardText = @($hard | Select-Object -Unique) -join '/'
    switch ($softText) {
        'ENDED' { return 'YES, a block ends it' }
        'FAILED' { return 'YES, a block makes it fail' }
        'STALLED' { return 'PARTLY, a block only stalls it: the abort seen in reality is not reproduced' }
        'HANGING' { return 'PARTLY, a block lets it hang: the immediate 10013 seen in reality is not reproduced' }
    }
    if ($softText -in 'ran', 'connected') {
        if ($hardText -eq $softText) { return 'NO, neither a soft nor a hard block touches it' }
        if ($hardText -cmatch '^[A-Z]+$') { return "ONLY WITH A HARD BLOCK ($hardText): a permit of another program overrides the soft block" }
    }
    "MIXED, soft block: $softText, hard block: $hardText"
}

# Records what a real ProtonVPN connect does to the loopback connections of this script. Adds no filter.
function Watch-RealConnect {
    Write-Host "`nR1  REAL CONNECT, no test filters. Connect ProtonVPN now (waiting up to 120 s)..."
    if (Get-TunnelState) { Write-Host '    Skipped: the VPN is connected already. Disconnect it and run the script again.'; return }
    $pairs = @()
    try {
        Remove-Item "$OutFolder\R1-filters*.xml" -ErrorAction Ignore
        $pairs = @($kinds | ForEach-Object { [LoopbackPair]::new($_) })
        $start = [LoopbackPair]::Now; $startTime = Get-Date; $connected = $hit = $null
        do {
            Start-Sleep -Milliseconds 100; $now = [LoopbackPair]::Now
            if (-not $hit -and @($pairs | Where-Object { $_.Error -or $_.Failures -or $now - $_.LastTrip -gt 300 })) {
                $hit = $now; Save-Filters "$OutFolder\R1-filters-1.xml"   # now and below, because ProtonVPN can remove filters once it is connected
            }
            if (-not $connected -and (Get-TunnelState)) { $connected = $now; Save-Filters "$OutFolder\R1-filters-2.xml" }
        } while ($now - $start -lt 120000 -and -not ($connected -and $now - $connected -gt 8000))
        $first = $connected ? "the tunnel service ran after $([int]($connected - $start)) ms" : 'THE TUNNEL SERVICE NEVER RAN'
        Write-Host "    Watched from $($startTime.ToString('HH:mm:ss.fff')) local time, $first."
        Write-Host "    Add the ms below to that time and compare it with the ProtonVPN service log, which is in UTC."
        Write-Results @($pairs | ForEach-Object { Get-Result $_ $start })
        Write-Drops R1 (@($pairs.Port) + 9636) ([int](([LoopbackPair]::Now - $start) / 1000) + 5)   # 9636 is PingPlotter
    } catch { $script:failedRounds++; Write-Host "    R1 FAILED: $($_.Exception.Message)" }
    finally { foreach ($pair in $pairs) { $pair.Dispose() } }
}

function Get-TunnelState { [bool](Get-Service 'ProtonVPN WireGuard' -ErrorAction Ignore | Where-Object Status -EQ Running) }

$all = @{}
$v4 = 'AppAuthConnectV4'; $v6 = 'AppAuthConnectV6'; $both = $v4, $v6
$watch = [Diagnostics.Stopwatch]::StartNew()
Write-Host "wfp-repro $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), pwsh $($PSVersionTable.PSVersion), Windows $([Environment]::OSVersion.Version)"
$services = @(Get-Service 'ProtonVPN*', 'Adguard*' -ErrorAction Ignore | ForEach-Object { "$($_.Name)=$($_.Status)" })
Write-Host "Services: $($services ? ($services -join ', ') : 'no ProtonVPN or AdGuard service found')"
$vpn = (Get-TunnelState) ? 'VPN CONNECTED: its own filters can change the results, a real connect starts without them.' : 'VPN not connected.'
Write-Host $vpn
Write-Host "Times count from the first filter change. 'new' is a new connection about every 15 ms."

$kinds = @(foreach ($kind in 'v4', 'dual', 'v6', 'slow', 'write') {
    try { [LoopbackPair]::new($kind).Dispose(); $kind } catch { Write-Host "Socket kind $kind left out, it does not work here: $($_.Exception.Message)" }
})
if (-not $kinds) { Write-Host 'No loopback connection works at all, nothing tested.'; exit 1 }

Test-Case C0 'CONTROL no filter' 3 None
if (-not $Short) {
Test-Case C1 'CONTROL soft block stays, V4 layer only' 2 Stays $v4
Test-Case C2 'CONTROL soft block stays, V6 layer only' 2 Stays $v6
Test-Case C3 'CONTROL soft block stays, both layers' 3 Stays $both
Test-Case C4 'CONTROL hard block stays, both layers' 2 Stays $both HardBlock
}
Test-Case C5 'CONTROL loopback permits first, then blocks (order of 4.3.5)' 3 PermitFirst $both
Test-Case T1 'ONE BY ONE as in 5.1.10, gap 70 ms' $Rounds OneByOne $both SoftBlock 70
Test-Case T2 'ONE TRANSACTION (the fix), gap 70 ms' $Rounds Transaction $both SoftBlock 70
if (-not $Short) {
Test-Case T3 'One by one, V4 layer only, gap 100 ms' 2 OneByOne $v4 SoftBlock 100
Test-Case T4 'One by one, gap 30 ms' 3 OneByOne $both SoftBlock 30
Test-Case T5 'One by one, gap 130 ms' 3 OneByOne $both SoftBlock 130
Test-Case T6 'One by one, gap 600 ms' 2 OneByOne $both SoftBlock 600
}
Test-Case T7 "REMOVAL of blocks and permits with ProtonVPN's DestroyAllFilters" 16 Removal $both
Write-Host "    The library listed the loopback permit before the block in $($script:permitFirst) of $($script:pairsTotal) permit and block pairs"
$script:permitFirst = $script:pairsTotal = 0
Test-Case T8 'REMOVAL IN ONE TRANSACTION (the fix)' 16 RemovalTransaction $both
Write-Host "    The library listed the loopback permit before the block in $($script:permitFirst) of $($script:pairsTotal) permit and block pairs"
Write-Host '    T8 says something only for the kinds that T7 has ended or stalled.'

if (-not $Short) {
Write-Host "`nCan the test see the fault? T1 to T7 count only for lines with YES. $vpn"
foreach ($kind in $kinds) {
    Write-Host ('    {0,-5} existing: {1}' -f $kind, (Get-Verdict $kind Existing))
    if ($kind -notin 'slow', 'write') { Write-Host ('    {0,-5} new:      {1}' -f $kind, (Get-Verdict $kind New)) }
}
}
if ($RealConnect) { Watch-RealConnect } else { Write-Host "`nR1  real connect not recorded (needs -RealConnect)" }
Write-Host ("`nDone in {0:0} s, failed rounds: {1}. All test filters are removed." -f $watch.Elapsed.TotalSeconds, $script:failedRounds)
exit ($script:failedRounds ? 1 : 0)
