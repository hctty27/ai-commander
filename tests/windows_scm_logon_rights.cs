// Disposable SCM diagnostic helper. Never impersonates or starts a process.
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
public static class SyntheticLogonRights {
 [StructLayout(LayoutKind.Sequential)] struct LSA_STRING { public ushort Length,MaximumLength; public IntPtr Buffer; }
 [StructLayout(LayoutKind.Sequential)] struct LSA_ATTRIBUTES { public uint Length; public IntPtr RootDirectory,ObjectName; public uint Attributes; public IntPtr SecurityDescriptor,SecurityQualityOfService; }
 [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr system,ref LSA_ATTRIBUTES attributes,uint access,out IntPtr policy);
 [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr policy);
 [DllImport("advapi32.dll")] static extern uint LsaFreeMemory(IntPtr buffer);
 [DllImport("advapi32.dll")] static extern uint LsaNtStatusToWinError(uint status);
 [DllImport("advapi32.dll")] static extern uint LsaEnumerateAccountRights(IntPtr policy,byte[] sid,out IntPtr rights,out uint count);
 [DllImport("advapi32.dll")] static extern uint LsaAddAccountRights(IntPtr policy,byte[] sid,ref LSA_STRING right,uint count);
 [DllImport("advapi32.dll")] static extern uint LsaRemoveAccountRights(IntPtr policy,byte[] sid,[MarshalAs(UnmanagedType.U1)] bool all,ref LSA_STRING right,uint count);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)] static extern bool LogonUserW(string user,string domain,IntPtr password,int type,int provider,out IntPtr token);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr handle);
 const string ServiceRight="SeServiceLogonRight";
 static void RequireFixture(string user,string expectedSid) {
  if(!System.Text.RegularExpressions.Regex.IsMatch(user,"^aics[0-9a-f]{12}$")) throw new ArgumentException("not owned synthetic account");
  SecurityIdentifier id=(SecurityIdentifier)new NTAccount(Environment.MachineName,user).Translate(typeof(SecurityIdentifier));
  if(id.Value!=expectedSid) throw new ArgumentException("synthetic SID mismatch");
 }
 static byte[] SidBytes(string sid) { SecurityIdentifier id=new SecurityIdentifier(sid); byte[] b=new byte[id.BinaryLength]; id.GetBinaryForm(b,0); return b; }
 static IntPtr Open(uint access) { LSA_ATTRIBUTES a=new LSA_ATTRIBUTES(); a.Length=(uint)Marshal.SizeOf(typeof(LSA_ATTRIBUTES)); IntPtr p; Throw(LsaOpenPolicy(IntPtr.Zero,ref a,access,out p)); return p; }
 static void Throw(uint status) { if(status!=0) throw new Win32Exception((int)LsaNtStatusToWinError(status)); }
 public static string[] Rights(string user,string sid) {
  RequireFixture(user,sid); IntPtr p=Open(0x800),buf=IntPtr.Zero;
  try {
   uint count,status=LsaEnumerateAccountRights(p,SidBytes(sid),out buf,out count);
   if(status!=0) { if(LsaNtStatusToWinError(status)==2) return new string[0]; Throw(status); }
   int size=Marshal.SizeOf(typeof(LSA_STRING)); string[] result=new string[count];
   for(int i=0;i<count;i++) { LSA_STRING r=(LSA_STRING)Marshal.PtrToStructure(IntPtr.Add(buf,i*size),typeof(LSA_STRING)); result[i]=Marshal.PtrToStringUni(r.Buffer,r.Length/2); }
   return result;
  } finally { if(buf!=IntPtr.Zero)LsaFreeMemory(buf); LsaClose(p); }
 }
 public static int Logon(string user,string sid,SecureString secure,int type) {
  RequireFixture(user,sid); if(type!=2&&type!=4&&type!=5) throw new ArgumentException("unsupported fixture logon");
  IntPtr password=Marshal.SecureStringToGlobalAllocUnicode(secure),token=IntPtr.Zero;
  try {
   if(!LogonUserW(user,Environment.MachineName,password,type,0,out token)) return Marshal.GetLastWin32Error();
   using(WindowsIdentity identity=new WindowsIdentity(token)) if(identity.User.Value!=sid) throw new InvalidOperationException("unexpected logon identity");
   return 0;
  } finally { if(token!=IntPtr.Zero)CloseHandle(token); Marshal.ZeroFreeGlobalAllocUnicode(password); }
 }
 public static void ChangeServiceRight(string user,string sid,bool add) {
  RequireFixture(user,sid);
  IntPtr p=Open(add?0x810u:0x800u);
  LSA_STRING r=new LSA_STRING(); r.Buffer=Marshal.StringToHGlobalUni(ServiceRight); r.Length=(ushort)(ServiceRight.Length*2); r.MaximumLength=(ushort)(r.Length+2);
  try { if(add) Throw(LsaAddAccountRights(p,SidBytes(sid),ref r,1)); else Throw(LsaRemoveAccountRights(p,SidBytes(sid),false,ref r,1)); }
  finally { Marshal.FreeHGlobal(r.Buffer); LsaClose(p); }
 }
}
