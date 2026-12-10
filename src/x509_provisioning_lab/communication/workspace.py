"""Restrict disposable native workspaces to the current OS user.

On Windows Python 3.11 mkdir(mode=0700) does not set a private ACL. Apply a
protected, inheritable DACL using the OS security API; verify its ACEs before
private material is written. SYSTEM is permitted for OS administration.
Local, cooperative same-user processes are the supported security boundary.
"""
import os
import stat
from ..v2.errors import require
from ..v2.store import check_path


def _windows(path, *, apply):
    import ctypes as C
    from ctypes import wintypes as W
    adv=C.WinDLL('advapi32',use_last_error=True)
    k=C.WinDLL('kernel32',use_last_error=True)
    ptr=C.c_void_p
    def function(dll,name,restype,*args):
        f=getattr(dll,name);f.restype=restype;f.argtypes=args;return f
    open_token=function(adv,'OpenProcessToken',W.BOOL,W.HANDLE,W.DWORD,C.POINTER(W.HANDLE))
    token_info=function(adv,'GetTokenInformation',W.BOOL,W.HANDLE,C.c_int,ptr,W.DWORD,C.POINTER(W.DWORD))
    get_process=function(k,'GetCurrentProcess',W.HANDLE)
    close_handle=function(k,'CloseHandle',W.BOOL,W.HANDLE)
    local_free=function(k,'LocalFree',ptr,ptr)
    sid_to_text=function(adv,'ConvertSidToStringSidW',W.BOOL,ptr,C.POINTER(ptr))
    from_sddl=function(adv,'ConvertStringSecurityDescriptorToSecurityDescriptorW',W.BOOL,W.LPCWSTR,W.DWORD,C.POINTER(ptr),C.POINTER(W.DWORD))
    set_security=function(adv,'SetNamedSecurityInfoW',W.DWORD,W.LPWSTR,C.c_int,W.DWORD,ptr,ptr,ptr,ptr)
    get_security=function(adv,'GetFileSecurityW',W.BOOL,W.LPCWSTR,W.DWORD,ptr,W.DWORD,C.POINTER(W.DWORD))
    get_dacl=function(adv,'GetSecurityDescriptorDacl',W.BOOL,ptr,C.POINTER(W.BOOL),C.POINTER(ptr),C.POINTER(W.BOOL))
    get_control=function(adv,'GetSecurityDescriptorControl',W.BOOL,ptr,C.POINTER(W.WORD),C.POINTER(W.DWORD))
    def check(ok):
        if not ok:raise C.WinError(C.get_last_error())
    token=W.HANDLE();check(open_token(get_process(),8,C.byref(token)))
    try:
        n=W.DWORD();token_info(token,1,None,0,C.byref(n))
        require(0<n.value<=65536,'CM_NOT_READY','Invalid OS token size',503)
        buf=C.create_string_buffer(n.value);check(token_info(token,1,buf,n.value,C.byref(n)))
        # TOKEN_USER begins with SID_AND_ATTRIBUTES.Sid.
        sid=C.cast(buf,C.POINTER(ptr))[0];text=ptr();check(sid_to_text(sid,C.byref(text)))
        try:user=C.wstring_at(text)
        finally:local_free(text)
    finally:close_handle(token)
    users=[user]+([] if user=='S-1-5-18' else ['SY'])
    sddl='D:P'+''.join(f'(A;OICI;FA;;;{u})' for u in users)
    expected=ptr();check(from_sddl(sddl,1,C.byref(expected),None))
    try:
        # DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION.
        if apply:
            present=W.BOOL();defaulted=W.BOOL();dacl=ptr()
            check(get_dacl(expected,C.byref(present),C.byref(dacl),C.byref(defaulted)))
            err=set_security(str(path),1,0x80000004,None,None,dacl,None)
            if err:raise C.WinError(err)
        n=W.DWORD();get_security(str(path),4,None,0,C.byref(n))
        require(0<n.value<=65536,'CM_NOT_READY','Invalid workspace security descriptor',503)
        actual=C.create_string_buffer(n.value);check(get_security(str(path),4,actual,n.value,C.byref(n)))
        def acl(sd):
            present=W.BOOL();defaulted=W.BOOL();p=ptr()
            check(get_dacl(sd,C.byref(present),C.byref(p),C.byref(defaulted)))
            control=W.WORD();revision=W.DWORD();check(get_control(sd,C.byref(control),C.byref(revision)))
            require(present.value and p.value and control.value&0x1000,'CM_NOT_READY','Workspace DACL is not protected',503)
            # ACL header: revision, reserved, size, ACE count, reserved.
            import struct
            _,_,size,count,_=struct.unpack('<BBHHH',C.string_at(p,8))
            require(8<=size<=65535 and count<=8,'CM_NOT_READY','Unexpected workspace ACL',503)
            data=C.string_at(p,size);pos=8;aces=[]
            for _ in range(count):
                require(pos+4<=size,'CM_NOT_READY','Truncated workspace ACL',503)
                length=int.from_bytes(data[pos+2:pos+4],'little')
                require(4<=length<=size-pos,'CM_NOT_READY','Invalid workspace ACE',503)
                aces.append(data[pos:pos+length]);pos+=length
            return sorted(aces)
        require(acl(actual)==acl(expected),'CM_NOT_READY','Workspace ACL differs from private policy',503)
    finally:local_free(expected)


def secure_workspace(path, *, apply=False):
    path=check_path(path)
    info=path.lstat()
    require(stat.S_ISDIR(info.st_mode) and not getattr(info,'st_file_attributes',0)&0x400,
            'CM_NOT_READY','Unsafe workspace directory',503)
    if os.name=='nt':
        _windows(path,apply=apply)
    else:
        require(info.st_uid==os.geteuid() and info.st_mode&0o077==0,
                'CM_NOT_READY','Workspace not private to current OS user',503)
