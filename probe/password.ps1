# Temporary: does Windows refuse a random password because it contains part of the account name?
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class Net {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] public struct U {
    public string name; public string password; public int age; public int priv;
    public string home; public string comment; public int flags; public string script; }
  [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] static extern int NetUserAdd(string s, int level, ref U u, IntPtr e);
  [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] static extern int NetUserDel(string s, string n);
  public static int Add(string n, string p) {
    U u = new U(); u.name = n; u.password = p; u.priv = 1; u.flags = 0x10041;
    int r = NetUserAdd(null, 1, ref u, IntPtr.Zero); if (r == 0) NetUserDel(null, n); return r; }
}
'@
$fill = 'Q7mZ2kWv9TqL4nRc8JyF3dGp6KtU5wEe7BzM'
$cases = @(
  @('control, no part of the name', "${fill}aA1!"),
  @('contains sbx', "${fill}sbxaA1!"),
  @('contains sBX', "${fill}sBXaA1!"),
  @('contains h01', "${fill}h01aA1!"),
  @('contains happy', "${fill}happyaA1!"),
  @('contains bx only', "${fill}bx7aA1!")
)
foreach ($case in $cases) {
  $codes = 1..3 | ForEach-Object { [Net]::Add('happy-sbx-h01', $case[1]) }
  "PROBE password | $($case[0]) | $($codes -join ',')"
}
# Passwords made as install-sandbox makes them. Every account is deleted again at once.
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 32
$tries = 3000; $refused = 0; $codes = @{}
for ($i = 0; $i -lt $tries; $i++) {
  $rng.GetBytes($bytes)
  $password = [BitConverter]::ToString($bytes).Replace('-', '') + 'aA1!'
  $code = [Net]::Add('happy-sbx-h01', $password)
  $codes["$code"] = 1 + $codes["$code"]
  if ($code -ne 0) {
    $refused++
    $parts = @('happy', 'sbx', 'h01') | Where-Object { $password -match $_ }
    "PROBE password | refused with $code, contains: $($parts -join ' ')"
  } else {
    foreach ($part in 'happy', 'sbx', 'h01') { if ($password -match $part) { "PROBE password | accepted although it contains $part" } }
  }
}
"PROBE password | $refused of $tries random hex passwords refused; codes $(($codes.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ' ')"
net accounts | Select-String 'password' | ForEach-Object { "PROBE policy | $_" }
exit 0
