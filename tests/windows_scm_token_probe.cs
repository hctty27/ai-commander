using System;
using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;

static class Probe {
 [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr token);
 [DllImport("advapi32.dll", SetLastError=true)] static extern bool DuplicateToken(IntPtr token,int level,out IntPtr duplicate);
 [DllImport("advapi32.dll", SetLastError=true)] static extern bool CheckTokenMembership(IntPtr token,byte[] sid,out bool member);
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool CloseHandle(IntPtr handle);
 static bool ActiveAdmin(IntPtr token) {
  IntPtr duplicate;
  if(!DuplicateToken(token,2,out duplicate)) throw new System.ComponentModel.Win32Exception();
  try {
   SecurityIdentifier sid=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
   byte[] bytes=new byte[sid.BinaryLength]; sid.GetBinaryForm(bytes,0);
   bool member; if(!CheckTokenMembership(duplicate,bytes,out member)) throw new System.ComponentModel.Win32Exception(); return member;
  } finally { CloseHandle(duplicate); }
 }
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
  IntPtr token=IntPtr.Zero;
  try {
   if(!OpenProcessToken(Process.GetCurrentProcess().Handle,0x000A,out token)) throw new System.ComponentModel.Win32Exception();
   using(WindowsIdentity id=new WindowsIdentity(token)) {
   bool owner=id.User.Value==sid, admin=ActiveAdmin(token);
   bool builtin=id.User.Value=="S-1-5-18" || id.User.Value=="S-1-5-19" || id.User.Value=="S-1-5-20";
   bool elevated=Elevated(token); int integrity=Integrity(token);
   bool imageWrite=false;
   try { using(FileStream f=File.Open(Process.GetCurrentProcess().MainModule.FileName,FileMode.Open,FileAccess.Write,FileShare.ReadWrite)) {imageWrite=true;} } catch(UnauthorizedAccessException) {} catch(IOException) {}
   string body=String.Join("\n",new string[]{"owner="+Bit(owner),"admin="+Bit(admin),"builtin="+Bit(builtin),"elevated="+Bit(elevated),"integrity="+integrity,"session="+Process.GetCurrentProcess().SessionId,"guard="+Bit(!admin&&!builtin&&!elevated&&integrity<0x3000),"imageWriteOpen="+Bit(imageWrite)});
   File.WriteAllText(dest+".tmp",body); File.Move(dest+".tmp",dest);
  } } catch(Exception error) {
   try { File.WriteAllText(dest+".error",error.GetType().FullName+" HRESULT=0x"+error.HResult.ToString("X8")); } catch { }
   throw;
  } finally { if(token!=IntPtr.Zero) CloseHandle(token); }
 }
 sealed class ProbeService:ServiceBase {
  readonly string sid,dest;
  public ProbeService(string name,string s,string d){ServiceName=name;sid=s;dest=d;CanStop=true;}
  protected override void OnStart(string[] args){Report(sid,dest);}
  protected override void OnStop(){File.WriteAllText(dest+".stopped","stopped");}
 }
 static void Main(string[] args) {
  if(args.Length==4 && args[0]=="service") ServiceBase.Run(new ProbeService(args[1],args[2],args[3]));
  else throw new ArgumentException("invalid fixture arguments");
 }
}
