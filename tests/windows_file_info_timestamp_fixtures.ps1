param([Parameter(Mandatory=$true)][string]$Base,[Parameter(Mandatory=$true)][string]$ExpectedSid,[switch]$Check)
$ErrorActionPreference='Stop'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if($identity.User.Value -ne $ExpectedSid -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'expected actual standard-user token'}
$root=Join-Path $Base 'Allowed'
$outside=Join-Path $Base 'outside.txt'
$items=@()
$offsets=@(0,1000,4000,4998,4999,5000,5001,6000,9990,9994,9995,9996,9994000,9994999,9995000,9996000)
$epoch=[DateTime]::new(1970,1,1,0,0,0,[DateTimeKind]::Utc)
$birth=[DateTime]::new(2025,1,1,0,0,0,[DateTimeKind]::Utc)
$modified=$epoch.AddSeconds(1800000000)
$accessed=$epoch.AddSeconds(1900000000)
if(-not $Check){
    New-Item -ItemType Directory -Path $root | Out-Null
    [IO.File]::WriteAllBytes($outside,[Text.Encoding]::ASCII.GetBytes('SYNTHETIC_OUTSIDE_TOKEN'))
}
for($i=0;$i -lt $offsets.Count;$i++){
    $p=Join-Path $root ("positive-{0}.txt" -f $i)
    $c=$birth.AddTicks($offsets[($i+3)%$offsets.Count])
    $m=$modified.AddTicks($offsets[$i])
    $a=$accessed.AddTicks($offsets[$offsets.Count-1-$i])
    if(-not $Check){
        [IO.File]::WriteAllBytes($p,[Text.Encoding]::ASCII.GetBytes("alpha`nbeta`n"))
        [IO.File]::SetCreationTimeUtc($p,$c)
        [IO.File]::SetLastWriteTimeUtc($p,$m)
        [IO.File]::SetLastAccessTimeUtc($p,$a)
    }
    $actual=@([IO.File]::GetCreationTimeUtc($p),[IO.File]::GetLastWriteTimeUtc($p),[IO.File]::GetLastAccessTimeUtc($p))
    $ns=@()
    for($j=0;$j -lt 3;$j++){
        $want=@($c,$m,$a)[$j]
        if($actual[$j].Ticks -ne $want.Ticks){throw ('NTFS exact requested 100ns timestamp not preserved: '+$p)}
        $ns += ([long]($actual[$j].Ticks-$epoch.Ticks)*[long]100).ToString()
    }
    $items += [ordered]@{path=$p;ns=$ns}
}
$items | ConvertTo-Json -Depth 4 -Compress
