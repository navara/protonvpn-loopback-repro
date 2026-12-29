# Runs the patched IpFilter.cs itself against a simulated filter engine.
$stub=@'
namespace ProtonVPN.Logging.Contracts { public interface ILogger { void Error<T>(string m, System.Exception e); } }
namespace ProtonVPN.Logging.Contracts.Events.FirewallLogs { public class FirewallLog {} }
namespace Autofac { public interface IStartable { void Start(); } }
namespace ProtonVPN.NetworkFilter {
 using System; using System.Collections.Generic;
 public enum SessionType { Dynamic, Permanent } public enum Layer { OutboundIPPacketV4 }
 public class DisplayData { public string Name; public string Description; }
 public class NetworkFilterException : Exception { public uint Code { get; } public NetworkFilterException(uint c) : base("code " + c.ToString("X")) { Code = c; } }
 public class Session {
  public SessionType Type; public static Session Dynamic() => new Session(); public static Session Permanent() => new Session { Type = SessionType.Permanent }; public void Close() {}
  public List<string> Active = new List<string>(), Pending; public Queue<uint> StartErrors = new Queue<uint>(), CommitErrors = new Queue<uint>(), AbortErrors = new Queue<uint>(); public bool CommitLoses; public List<string> Calls = new List<string>();
  static void Check(Queue<uint> q) { if (q.Count > 0) { uint c = q.Dequeue(); if (c != 0) throw new NetworkFilterException(c); } }
  public void StartTransaction() { Calls.Add("start"); if (Pending != null) throw new NetworkFilterException(0x8032000E); Check(StartErrors); Pending = new List<string>(Active); }
  public void CommitTransaction() { Calls.Add("commit"); if (Pending == null) throw new NetworkFilterException(0x8032000D); if (CommitLoses) { Pending = null; throw new NetworkFilterException(0x8032000F); } Check(CommitErrors); Active = Pending; Pending = null; }
  public void AbortTransaction() { Calls.Add("abort"); if (Pending == null) throw new NetworkFilterException(0x8032000D); Check(AbortErrors); Pending = null; }
  public void Add(string f) { (Pending ?? Active).Add(f); } public void Remove(string f) { (Pending ?? Active).Remove(f); }
 }
 public class Sublayer { public Sublayer(IpFilter f, Guid g) {} public void DestroyAllFilters() {} public void DestroyFilter(Guid g) {} }
 public class IpFilter { public Session Session; public IpFilter(Session s, Guid g) { Session = s; } public static IpFilter Create(Session s, DisplayData d, bool p = false, Guid g = new Guid()) => new IpFilter(s, g);
  public static bool IsRegistered(Session s, Guid g) => true; public Sublayer CreateSublayer(DisplayData d, uint w, bool p = false, Guid g = new Guid()) => new Sublayer(this, g); public void CreateCallout(DisplayData d, Guid g, Layer l, bool p) {} }
}
public static class Race {   // another thread adds a filter while a removal is open and gets aborted
 public static string Run(ProtonVPN.Service.Firewall.IpFilter f) {
  var s = f.DynamicInstance.Session; s.Active.AddRange(new[] { "block", "permit" }); var open = new System.Threading.ManualResetEventSlim(); bool early = false, done = false;
  var other = new System.Threading.Thread(() => { open.Wait(); f.AddDynamicFilter(x => { s.Add("app"); return System.Guid.NewGuid(); }); done = true; }); other.Start();
  try { f.RemoveAtOnce(ProtonVPN.NetworkFilter.SessionType.Dynamic, () => { s.Remove("permit"); open.Set(); System.Threading.Thread.Sleep(300); early = done; throw new ProtonVPN.NetworkFilter.NetworkFilterException(5); }); } catch (ProtonVPN.NetworkFilter.NetworkFilterException) {}
  return (other.Join(3000) ? "" : "DEADLOCK ") + (early ? "joined " : "waited ") + string.Join("+", s.Active);
 } }
public class Log : ProtonVPN.Logging.Contracts.ILogger { public int N; public void Error<T>(string m, System.Exception e) { N++; } }
'@
$stub | Set-Content "$env:TEMP\stub.cs"
Add-Type -Path "$env:TEMP\stub.cs","$PSScriptRoot\win-app\src\ProtonVPN.Service\Firewall\IpFilter.cs" -IgnoreWarnings -WarningAction SilentlyContinue
$fail=0
function Case($n,$add,$setup,$action,$throws,$active,$calls,$open='False'){
  $f=[ProtonVPN.Service.Firewall.IpFilter]::new([Log]::new()); $f.Start(); $script:s=$f.DynamicInstance.Session; $s.Calls.Clear(); if(-not $add){ $s.Active.AddRange([string[]]('block','permit')) }; & $setup; $script:runs=0; $e=''
  try { if($add){$f.AddAtOnce('Dynamic',$action)}else{$f.RemoveAtOnce('Dynamic',$action)} } catch { $e=$_.Exception.InnerException.Message ?? $_.Exception.Message }
  $g="$($s.Active -join '+') | $($s.Calls -join ',') | open=$($null -ne $s.Pending) | $e"; $w="$active | $calls | open=$open | $throws"
  if($g -eq $w){"PASS $n"}else{"FAIL $n`n  got  $g`n  want $w";$script:fail++} }
$addOk={ $script:s.Add('block'); $script:s.Add('permit') }; $addBad={ $script:s.Add('block'); throw [ProtonVPN.NetworkFilter.NetworkFilterException]::new(5) }
$rm={ $script:s.Remove('permit'); $script:s.Remove('block') }; $rmBad={ $script:s.Remove('permit'); throw [ProtonVPN.NetworkFilter.NetworkFilterException]::new(5) }
Case 'add works' $true {} $addOk '' 'block+permit' 'start,commit'
Case 'add fails halfway: block stays' $true {} $addBad 'code 5' 'block' 'start,commit'
Case 'commit fails: added again without transaction' $true { $s.CommitErrors.Enqueue(9) } $addOk '' 'block+permit' 'start,commit,abort'
Case 'add and commit fail: block still there' $true { $s.CommitErrors.Enqueue(9) } $addBad 'code 5' 'block' 'start,commit,abort'
Case 'leftover transaction is aborted first' $true { $s.StartTransaction(); $s.Calls.Clear() } $addOk '' 'block+permit' 'start,abort,start,commit'
Case 'start times out: error as today, nothing open' $true { $s.StartErrors.Enqueue(0x80320012u) } $addOk 'code 80320012' '' 'start'
Case 'remove works' $false {} $rm '' '' 'start,commit'
Case 'remove fails halfway: all filters stay' $false {} $rmBad 'code 5' 'block+permit' 'start,abort'
Case 'remove, commit fails: removed one by one' $false { $s.CommitErrors.Enqueue(9) } $rm '' '' 'start,commit,abort'
Case 'other exception type leaves nothing open' $false {} { throw [InvalidOperationException]::new('x') } 'x' 'block+permit' 'start,abort'
Case 'commit and abort fail: error, no false success' $true { $s.CommitErrors.Enqueue(9); $s.AbortErrors.Enqueue(8) } $addOk 'code 9' '' 'start,commit,abort' 'True'
Case 'commit fails, transaction already gone: added again' $true { $s.CommitLoses = $true } $addOk '' 'block+permit' 'start,commit,abort'
Case 'leftover transaction cannot be aborted: error' $true { $s.StartTransaction(); $s.Calls.Clear(); $s.AbortErrors.Enqueue(8) } $addOk 'code 8032000E' '' 'start,abort' 'True'
$f=[ProtonVPN.Service.Firewall.IpFilter]::new([Log]::new()); $f.Start(); $g=[Race]::Run($f)
if($g -eq 'waited block+permit+app'){'PASS filter of another thread waits and survives the abort'}else{"FAIL race: $g";$fail++}
"failed: $fail"; exit $fail
