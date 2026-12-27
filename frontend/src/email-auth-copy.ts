const zh:Record<string,string>={
  'Email address':'电子邮箱','Password':'密码','Confirm password':'确认密码',
  'New password':'新密码','Sign in with email':'使用邮箱登录','Create an account':'创建账户',
  'Forgot password?':'忘记密码？','Back to sign in':'返回登录','Already have an account?':'已有账户？',
  'Send verification email':'发送验证邮件','Send reset email':'发送重置邮件',
  'Create your password':'设置密码','Reset your password':'重置密码','Set password':'设置密码',
  'Save new password':'保存新密码','Check your email':'查看邮件',
  'If the address is eligible, a verification email will arrive shortly.':'如果该地址符合条件，验证邮件将很快送达。',
  'If the address is eligible, a password reset email will arrive shortly.':'如果该地址符合条件，密码重置邮件将很快送达。',
  'Use the link in the email to finish creating your account.':'通过邮件中的链接完成注册。',
  'Use the link in the email to choose a new password.':'通过邮件中的链接设置新密码。',
  'Account created':'账户已创建','Your password has been reset':'密码已重置',
  'Sign in with your email and password.':'使用邮箱与密码登录。',
  'Enter a valid email address.':'请输入有效的电子邮箱地址。',
  'Enter your password.':'请输入密码。','Enter your new password.':'请输入新密码。',
  'Passwords must match.':'两次输入的密码不一致。',
  'Email or password is incorrect.':'邮箱或密码不正确。',
  'This link is invalid or has expired.':'链接无效或已过期。',
  'Too many attempts. Please try again later.':'操作过于频繁，请稍后重试。',
  'Request failed. Please try again.':'操作失败，请重试。',
  'Show password':'显示密码','Hide password':'隐藏密码',
  'Please wait…':'请稍候…','or':'或'
};
export const emailAuthText=(locale:string,key:string)=>locale==='zh-CN'?(zh[key]??key):key;
