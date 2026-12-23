# Reference list of .NET calls to System.Security.Cryptography and Org.BouncyCastle members for tools/check_il.py (SPEC D46), made with
# Microsoft's own readers: System.Reflection.Metadata (metadata, method bodies) and System.Reflection.Emit.OpCodes.
# usage: il_oracle.ps1 LISTFILE OUT.txt   (one path per line; the files are only read)
# F<TAB>path<TAB>bodies<TAB>bad; C<TAB>rva<TAB>Namespace.Type (Outer/Nested)<TAB>member<TAB>Declaring.Type::Method<TAB>previous two instructions<TAB>signature length; N: no metadata; E: refused
param([string]$list,[string]$out)
$b='C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin'
$srm=(Get-ChildItem $b -Recurse -Filter System.Reflection.Metadata.dll | ? {$_.DirectoryName -match 'Bin$|Roslyn$'} | select -First 1).DirectoryName
Add-Type -TypeDefinition @"
using System; using System.IO; using System.Reflection;
public static class R { static string d; public static void On(string dir){ d=dir; AppDomain.CurrentDomain.AssemblyResolve += (o,a)=>{ string p=Path.Combine(d,new AssemblyName(a.Name).Name+".dll"); return File.Exists(p)?Assembly.LoadFrom(p):null; }; } }
"@
[R]::On($srm)
[void][Reflection.Assembly]::LoadFrom("$srm\System.Reflection.Metadata.dll")
$src=@'
using System; using System.IO; using System.Text; using System.Collections.Generic; using System.Reflection.Emit; using System.Reflection.Metadata; using System.Reflection.Metadata.Ecma335; using System.Reflection.PortableExecutable;
public static class T {
 static OpCode?[] one=new OpCode?[256], two=new OpCode?[256];
 static T(){ foreach(var f in typeof(OpCodes).GetFields()){ var o=(OpCode)f.GetValue(null); ushort v=(ushort)o.Value; if(o.OpCodeType==OpCodeType.Nternal) continue; if(o.Size==1) one[v]=o; else two[v&255]=o; } }
 static string Name(MetadataReader m, TypeReferenceHandle h){ var t=m.GetTypeReference(h); string n=m.GetString(t.Name), s=m.GetString(t.Namespace); if(t.ResolutionScope.Kind==HandleKind.TypeReference) return Name(m,(TypeReferenceHandle)t.ResolutionScope)+"/"+n; return s==""?n:s+"."+n; }
 public static void Run(string p, TextWriter w){ var sb=new StringBuilder(); int bodies=0,bad=0;
  using(var fs=File.OpenRead(p)) using(var pe=new PEReader(fs)){ if(!pe.HasMetadata){ w.WriteLine("N\t"+p); return; } var m=pe.GetMetadataReader();
   foreach(var mh in m.MethodDefinitions){ var md=m.GetMethodDefinition(mh); if(md.RelativeVirtualAddress==0||((int)md.ImplAttributes&3)!=0) continue; bodies++;
    MethodBodyBlock body; try{ body=pe.GetMethodBody(md.RelativeVirtualAddress);}catch(BadImageFormatException){ bad++; continue; }
    byte[] il=body.GetILBytes(); int first=(pe.GetSectionData(md.RelativeVirtualAddress).GetContent(0,1)[0]&3)==2?1:12; string p1="",p2=""; int i=0;
    while(i<il.Length){ int at=i; OpCode? q=il[i]==0xFE&&i+1<il.Length?two[il[++i]]:one[il[i]]; i++; if(q==null){ bad++; break; } var o=q.Value; int v=0,n;
     switch(o.OperandType){ case OperandType.InlineNone:n=0;break; case OperandType.ShortInlineBrTarget: case OperandType.ShortInlineI: case OperandType.ShortInlineVar:n=1;break; case OperandType.InlineVar:n=2;break; case OperandType.InlineI8: case OperandType.InlineR:n=8;break; case OperandType.InlineSwitch:n=i+4<=il.Length?4+4*BitConverter.ToInt32(il,i):4;break; default:n=4;break; }
     if(n<0||i+n>il.Length){ bad++; break; } if(n==1) v=(sbyte)il[i]; else if(n==4) v=BitConverter.ToInt32(il,i); i+=n;
     if(o.Value==0) continue; string txt=o.Name+(n==1||n==4?" "+v:""); if(o.Name=="ldstr") try{ txt="ldstr "+m.GetUserString(MetadataTokens.UserStringHandle(v&0xFFFFFF)).Replace("\t"," ").Replace("\n"," ").Replace("\r"," "); }catch(Exception){}
     if((o.Name=="call"||o.Name=="callvirt"||o.Name=="newobj"||o.Name=="ldftn"||o.Name=="ldvirtftn")&&(v>>24)==0x0A&&(v&0xFFFFFF)<=m.GetTableRowCount(TableIndex.MemberRef)){ var r=m.GetMemberReference(MetadataTokens.MemberReferenceHandle(v&0xFFFFFF));
      if(r.Parent.Kind==HandleKind.TypeReference){ string tn=Name(m,(TypeReferenceHandle)r.Parent); if(o.Name=="newobj") txt="newobj "+tn; if(tn.StartsWith("System.Security.Cryptography.")||tn.StartsWith("Org.BouncyCastle.")){ var td=m.GetTypeDefinition(md.GetDeclaringType()); string ns=m.GetString(td.Namespace);
        sb.Append("C\t"+(md.RelativeVirtualAddress+first+at)+"\t"+tn+"\t"+m.GetString(r.Name)+"\t"+(ns==""?"":ns+".")+m.GetString(td.Name)+"::"+m.GetString(md.Name)+"\t"+p1+"\t"+p2+"\t"+m.GetBlobReader(r.Signature).Length+"\n"); } } }
     p2=p1; p1=txt; } } }
  w.WriteLine("F\t"+p+"\t"+bodies+"\t"+bad); w.Write(sb.ToString().Replace("\n","\r\n")); } }
'@
Add-Type -TypeDefinition $src -ReferencedAssemblies "$srm\System.Reflection.Metadata.dll","$srm\System.Collections.Immutable.dll",'netstandard' -ErrorAction Stop
$w=New-Object IO.StreamWriter $out
foreach($f in Get-Content $list){ try{ [T]::Run($f,$w) }catch{ $w.WriteLine("E`t$f`t"+$_.Exception.InnerException.GetType().Name) } }
$w.Close()
