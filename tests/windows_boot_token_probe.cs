using System;
using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;

static class Probe {
 [DllImport("advapi32.dll", SetLastError=true)] static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr buffer, int size, out int written);
 static int Integrity(IntPtr token) {
  int size; GetTokenInformation(token,25,IntPtr.Zero,0,out size);
  if(size<=0) throw new Exception("TokenIntegrityLevel size");
  IntPtr p=Marshal.AllocHGlobal(size);
  try {
   if(!GetTokenInformation(token,25,p,size,out size)) throw new System.ComponentModel.Win32Exception();
   SecurityIdentifier sid=new SecurityIdentifier(Marshal.ReadIntPtr(p));
   string[] parts=sid.Value.Split('-'); return Int32.Parse(parts[parts.Length-1]);
  } finally { Marshal.FreeHGlobal(p); }
 }
 static bool Elevated(IntPtr token) {
  IntPtr p=Marshal.AllocHGlobal(4);
  try { int n; if(!GetTokenInformation(token,20,p,4,out n)) throw new System.ComponentModel.Win32Exception(); return Marshal.ReadInt32(p)!=0; }
  finally { Marshal.FreeHGlobal(p); }
 }
 static string Bit(bool b) { return b ? "true" : "false"; }
 static void Report(string sid,string dest) {
  File.WriteAllText(dest+".entered","entered");
  try { using(WindowsIdentity id=WindowsIdentity.GetCurrent()) {
   bool owner=id.User.Value==sid, admin=new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
   bool builtin=id.User.Value=="S-1-5-18" || id.User.Value=="S-1-5-19" || id.User.Value=="S-1-5-20";
   bool elevated=Elevated(id.Token); int integrity=Integrity(id.Token);
   bool imageWrite=false;
   try { using(FileStream f=File.Open(Process.GetCurrentProcess().MainModule.FileName,FileMode.Open,FileAccess.Write,FileShare.ReadWrite)) {imageWrite=true;} } catch(UnauthorizedAccessException) {} catch(IOException) {}
   string body=String.Join("\n",new string[]{"owner="+Bit(owner),"admin="+Bit(admin),"builtin="+Bit(builtin),"elevated="+Bit(elevated),"integrity="+integrity,"session="+Process.GetCurrentProcess().SessionId,"guard="+Bit(!admin&&!builtin&&!elevated&&integrity<0x3000),"imageWriteOpen="+Bit(imageWrite)});
   File.WriteAllText(dest+".tmp",body); File.Move(dest+".tmp",dest);
  } } catch(Exception error) {
   try { File.WriteAllText(dest+".error",error.GetType().FullName+" HRESULT=0x"+error.HResult.ToString("X8")); } catch { }
   throw;
  }
 }
 sealed class ProbeService:ServiceBase {
  readonly string sid,dest;
  public ProbeService(string name,string s,string d){ServiceName=name;sid=s;dest=d;CanStop=true;}
  protected override void OnStart(string[] args){Report(sid,dest);}
 }
 static void Main(string[] args) {
  if(args.Length==3 && args[0]=="task") Report(args[1],args[2]);
  else if(args.Length==4 && args[0]=="service") ServiceBase.Run(new ProbeService(args[1],args[2],args[3]));
  else throw new ArgumentException("invalid fixture arguments");
 }
}
