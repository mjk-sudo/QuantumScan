# Writes the reference TypeRef lists for tools/check_clr.py with Visual Studio's System.Reflection.Metadata.
# usage: clr_oracle.ps1 refs LISTFILE OUT.txt   (LISTFILE: one path per line; files are only read)
param([string]$mode,[string]$list,[string]$out)
$b='C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin'
$srm=(Get-ChildItem $b -Recurse -Filter System.Reflection.Metadata.dll | ? {$_.DirectoryName -match 'Bin$|Roslyn$'} | select -First 1).DirectoryName
Add-Type -TypeDefinition @"
using System; using System.IO; using System.Reflection;
public static class R { static string d; public static void On(string dir){ d=dir; AppDomain.CurrentDomain.AssemblyResolve += (o,a)=>{ string p=Path.Combine(d,new AssemblyName(a.Name).Name+".dll"); return File.Exists(p)?Assembly.LoadFrom(p):null; }; } }
"@
[R]::On($srm)
[void][Reflection.Assembly]::LoadFrom("$srm\System.Reflection.Metadata.dll")
$src=@'
using System; using System.IO; using System.Collections.Generic; using System.Reflection.Metadata; using System.Reflection.PortableExecutable;
public static class T { public static List<string> Refs(string p, bool defs){ var r=new List<string>(); 
 using(var fs=File.OpenRead(p)) using(var pe=new PEReader(fs)){ if(!pe.HasMetadata) return null; var m=pe.GetMetadataReader();
 if(defs){ foreach(var h in m.TypeDefinitions){var t=m.GetTypeDefinition(h); string n=m.GetString(t.Namespace); if(n=="System.Security.Cryptography") r.Add(m.GetString(t.Name)+" "+(t.Attributes & System.Reflection.TypeAttributes.VisibilityMask));}}
 else foreach(var h in m.TypeReferences){var t=m.GetTypeReference(h); r.Add(m.GetString(t.Namespace)+"."+m.GetString(t.Name));}
 return r; } } }
'@
Add-Type -TypeDefinition $src -ReferencedAssemblies "$srm\System.Reflection.Metadata.dll","$srm\System.Collections.Immutable.dll",'netstandard' -ErrorAction Stop
$w=New-Object IO.StreamWriter $out
foreach($f in Get-Content $list){ try{ $r=[T]::Refs($f, $mode -eq 'defs') }catch{ $w.WriteLine("E`t$f`t"+$_.Exception.InnerException.GetType().Name); continue }
 if($r -eq $null){$w.WriteLine("N`t$f"); continue}; $w.WriteLine("F`t$f`t"+$r.Count); foreach($x in $r){$w.WriteLine("T`t$x")} }
$w.Close()
