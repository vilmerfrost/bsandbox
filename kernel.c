#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__APPLE__) && defined(__aarch64__)
#include <sandbox.h>
#include <sys/event.h>
#include <dirent.h>
#include <crt_externs.h>
#define ENV (*_NSGetEnviron())
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
extern int sandbox_check(pid_t,const char*,int,...) __attribute__((weak_import));
int bs_restricted(void) { return sandbox_check && sandbox_check(getpid(),NULL,0)>0; }
#elif defined(__linux__) && defined(__x86_64__)
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#define ENV environ
int bs_restricted(void) { return prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1 && prctl(PR_GET_SECCOMP,0,0,0,0)>0; }
#else
#error unsupported target
#endif
int64_t bs_path(const char *s, char *buf, size_t cap) {
    if (cap<PATH_MAX) { errno=ENAMETOOLONG; return -1; }
    return realpath(s,buf) ? (int64_t)strlen(buf) : -1;
}
uint64_t bs_info(char *buf,size_t cap,int *abi,int *sec) {
    struct utsname u; *abi=*sec=0;
#ifdef __linux__
    *abi=syscall(SYS_landlock_create_ruleset,NULL,0,LANDLOCK_CREATE_RULESET_VERSION);
    *sec=syscall(SYS_seccomp,SECCOMP_GET_ACTION_AVAIL,0,&(unsigned){SECCOMP_RET_ERRNO})==0;
#endif
    return uname(&u)?0:snprintf(buf,cap,"%s",u.release);
}
int bs_owner_access(const char *s) { return fchmodat(AT_FDCWD,s,0700,AT_SYMLINK_NOFOLLOW); }
static char *next(char *s) { return s+strlen(s)+1; }
extern uint64_t bs_now(void);
static volatile sig_atomic_t interrupted,child;
static void stop(int s) { interrupted=s; if (child>0) kill(child,SIGKILL); }
static int remaining(uint64_t end) { if (!end) return -1; uint64_t now=bs_now(); return end>now?(int)(end-now):0; }
#ifdef __linux__
static char ledger[65536];
static int lock_paths(char *paths) {
    struct landlock_ruleset_attr set={.handled_access_fs=(1ULL<<15)-1};
    int fd=syscall(SYS_landlock_create_ruleset,&set,sizeof set,0); if (fd<0 || prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)) return -1;
    for (char *p=paths; *p; p=next(p)) {
        if (*p=='D') continue;
        struct stat st; int f=open(p+1,O_PATH|O_CLOEXEC|O_NOFOLLOW);
        if (f<0 || fstat(f,&st) || S_ISLNK(st.st_mode)) return -1;
        uint64_t access=*p=='W'?set.handled_access_fs:*p=='R'?13:LANDLOCK_ACCESS_FS_READ_DIR;
        if (!S_ISDIR(st.st_mode)) access&=7|LANDLOCK_ACCESS_FS_TRUNCATE;
        struct landlock_path_beneath_attr rule={.allowed_access=access,.parent_fd=f};
        if (syscall(SYS_landlock_add_rule,fd,LANDLOCK_RULE_PATH_BENEATH,&rule,0)) return -1;
        close(f);
    }
    return syscall(SYS_landlock_restrict_self,fd,0) || close(fd);
}
static int duplicate(int pid,int fd) {
    int task=syscall(SYS_pidfd_open,pid,0); if (task<0) return -1;
    int out=syscall(SYS_pidfd_getfd,task,fd,0),err=errno; close(task); errno=err; return out;
}
extern int bs_offer(unsigned,int,void*,size_t,void*,size_t,void*,size_t,int,unsigned);
extern int bs_loopback(void*,size_t);
static void broker(int listener,int task,char *rules,size_t nr,uint64_t end) {
    struct seccomp_notif n={0}; if (ioctl(listener,SECCOMP_IOCTL_NOTIF_RECV,&n)) return;
    struct seccomp_notif_resp r={.id=n.id,.error=-EPERM};
    if (n.data.nr==SYS_openat) {
        char name[PATH_MAX]; int f=-1;
        struct iovec dst={name,sizeof name},src={(void*)n.data.args[1],sizeof name};
        ssize_t z=(ledger[0] || (n.data.args[2]&O_CREAT))?process_vm_readv(n.pid,&dst,1,&src,1,0):0;
        if (z>0 && !ioctl(listener,SECCOMP_IOCTL_NOTIF_ID_VALID,&n.id))
            f=bs_offer(n.pid,n.data.args[0],name,z,rules,nr,ledger,sizeof ledger,n.data.args[2],n.data.args[3]);
        if (f>=0) {
            struct seccomp_notif_addfd a={.id=n.id,.srcfd=f,.flags=SECCOMP_ADDFD_FLAG_SEND,.newfd_flags=n.data.args[2]&O_CLOEXEC};
            int ok=ioctl(listener,SECCOMP_IOCTL_NOTIF_ADDFD,&a); close(f); if (ok>=0) return;
        } else { r.flags=SECCOMP_USER_NOTIF_FLAG_CONTINUE; r.error=0; }
        goto reply;
    }
    struct sockaddr_storage ss={0}; size_t len=n.data.args[2];
    struct iovec here={&ss,len},there={(void*)n.data.args[1],len};
    if (len>sizeof ss || process_vm_readv(n.pid,&here,1,&there,1,0)!=(ssize_t)len || !bs_loopback(&ss,len)) goto reply;
    int s=duplicate(n.pid,n.data.args[0]),flags=s<0?-1:fcntl(s,F_GETFL);
    if (flags>=0 && !ioctl(listener,SECCOMP_IOCTL_NOTIF_ID_VALID,&n.id) && !fcntl(s,F_SETFL,flags|O_NONBLOCK)) {
        r.error=connect(s,(struct sockaddr*)&ss,len)?-errno:0;
        if (r.error==-EINPROGRESS && !(flags&O_NONBLOCK)) {
            struct pollfd p[]={{s,POLLOUT,0},{task,POLLIN,0}}; int err; socklen_t sz=sizeof err; r.error=-EINTR;
            while (!interrupted && !ioctl(listener,SECCOMP_IOCTL_NOTIF_ID_VALID,&n.id)) {
                int ms=remaining(end); if (!ms) { r.error=-ETIMEDOUT; break; }
                int ready=poll(p,2,ms<0 || ms>100?100:ms); if (ready<0 || p[1].revents) break;
                if (ready) { r.error=getsockopt(s,SOL_SOCKET,SO_ERROR,&err,&sz)?-errno:-err; break; }
            }
        }
        fcntl(s,F_SETFL,flags);
    }
    if (s>=0) close(s);
reply: ioctl(listener,SECCOMP_IOCTL_NOTIF_SEND,&r);
}
#endif
static int setup_error(const char *step,const char *denial,int *fault) {
    *fault=errno?errno:EIO; if (errno==EPERM || errno==EACCES) fprintf(stderr,"%s\n",denial); else perror(step);
    return 78;
}
#define fatal(step) _exit(setup_error(step,denial,shared))
int bs_run(char *data,size_t size,char *rules,size_t nr,void *filter,size_t bytes,
           uint64_t ms,int flags,int *sig,int *timed,int *fault,const char *denial) {
    interrupted=child=*sig=*timed=*fault=0; if (!nr || (bytes && !filter)) return 78;
    for (int i=0;i<3;i++) if (fcntl(i,F_GETFD)<0 && open("/dev/null",O_RDWR)!=i) return setup_error("stdio",denial,fault);
    struct sigaction action={.sa_handler=stop}; sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT,&action,NULL) || sigaction(SIGTERM,&action,NULL) || sigaction(SIGHUP,&action,NULL)) return setup_error("signals",denial,fault);
    signal(SIGPIPE,SIG_IGN); signal(SIGCHLD,SIG_DFL);
    uint64_t end=ms?bs_now()+ms:0;
#ifdef __linux__
    memset(ledger,0,sizeof ledger); if (prctl(PR_SET_CHILD_SUBREAPER,1,0,0,0)) return setup_error("subreaper",denial,fault);
#endif
    int pair[2],status=0,local=flags&4,error=0; size_t slots=1; for (size_t i=0;i<size;i++) slots+=!data[i];
    size_t len=slots*sizeof(char*); int *shared=mmap(NULL,len,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON,-1,0);
    if (shared==MAP_FAILED) return setup_error("arguments",denial,fault);
    char *tmp=next(data), *p=next(tmp), **env=(char**)shared+1, **args=env;
    if (local && socketpair(AF_UNIX,SOCK_STREAM,0,pair)) { munmap(shared,len); return setup_error("broker setup",denial,fault); }
    while (*p) { *args++=p; p=next(p); }
    args++; for (int i=0;(p=next(p))<data+size;i++) args[i]=p;
    pid_t pid=fork(),waited;
    if (!pid) {
        signal(SIGINT,SIG_DFL); signal(SIGTERM,SIG_DFL); signal(SIGHUP,SIG_DFL); signal(SIGPIPE,SIG_DFL);
        if ((setpgid(0,0) && (errno!=EPERM || getpgrp()!=getpid())) || chdir(data) || ((flags&1) && dup2(2,1)<0)) fatal("child setup");
        if (flags&2) ENV=env;
        if (*tmp && setenv("TMPDIR",tmp,1)) fatal("TMPDIR");
#ifdef __APPLE__
        DIR *d=opendir("/dev/fd"); if (!d) fatal("descriptor table");
        errno=0; for (struct dirent *e;(e=readdir(d));) {
            int fd=atoi(e->d_name); if (fd>2 && fd!=dirfd(d) && close(fd)) fatal("close"); }
        if (errno || closedir(d)) fatal("descriptor cleanup");
        char *error=NULL; errno=0;
        if (sandbox_init(rules,0,&error)) {
            if (errno==EPERM || errno==EACCES) fatal("Seatbelt");
            *shared=EINVAL; fprintf(stderr,"Seatbelt: %s\n",error?error:strerror(errno)); _exit(78); }
#else
        if (local && dup2(pair[1],3)<0) fatal("broker");
        if (close_range(local?4:3,~0U,0)) fatal("close_range");
        if (lock_paths(rules)) fatal("Landlock");
        struct sock_fprog prog={.len=bytes/8,.filter=filter};
        int fd=syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,local?SECCOMP_FILTER_FLAG_NEW_LISTENER:0,&prog);
        if (fd<0) fatal("seccomp");
        if (local && (write(3,&fd,sizeof fd)!=sizeof fd || read(3,&fd,1)!=1 || close(3))) fatal("seccomp listener");
#endif
        if (!*args) _exit(0);
        execvp(*args,args); *shared=errno; perror("execvp"); _exit(*shared==ENOENT?127:126);
    }
    if (pid<0) { int saved=errno; munmap(shared,len); if (local) { close(pair[0]); close(pair[1]); } errno=saved; return setup_error("fork",denial,fault); }
    child=pid; // Only the child sets its group before exec. Concurrent setpgid races on Darwin.
#ifdef __linux__
    int listener=-1,fd; if (local) { close(pair[1]);
        if (read(pair[0],&fd,sizeof fd)==sizeof fd) {
            if ((listener=duplicate(pid,fd))>=0) write(pair[0],"y",1); else setup_error("seccomp listener",denial,fault); }
        close(pair[0]);
    }
    int task=syscall(SYS_pidfd_open,pid,0); if (task<0) error=setup_error("pidfd_open",denial,fault);
    struct pollfd fds[]={{task,POLLIN,0},{listener,POLLIN,0}};
    while (!error && !interrupted) {
        int left=remaining(end), n=poll(fds,2,left);
        if (n<0) { if (errno==EINTR) continue; error=setup_error("poll",denial,fault); break; }
        if (!n || !left || fds[0].revents) { *timed=!fds[0].revents; break; }
        if (fds[1].revents&POLLIN) broker(listener,task,rules,nr,end); else { close(listener); fds[1].fd=-1; }
    }
    for (int i=0;i<2;i++) if (fds[i].fd>=0) close(fds[i].fd);
#else
    int q=kqueue(); struct kevent ev; EV_SET(&ev,pid,EVFILT_PROC,EV_ADD|EV_ONESHOT,NOTE_EXIT,0,NULL);
    if (q<0 || kevent(q,&ev,1,NULL,0,NULL)<0) { if (errno!=ESRCH) error=setup_error("process event",denial,fault); }
    else while (!interrupted) {
        int left=remaining(end); struct timespec ts={left/1000,(left%1000)*1000000L};
        int n=kevent(q,NULL,0,&ev,1,ms?&ts:NULL); if (n>=0) { *timed=!n; break; }
        if (errno!=EINTR) { error=setup_error("kevent",denial,fault); break; }
    }
    if (q>=0) close(q);
#endif
    child=0; kill(pid,SIGKILL); kill(-pid,SIGKILL);
    do { waited=waitpid(pid,&status,0); } while (waited<0 && errno==EINTR);
#ifdef __linux__
    while (waitpid(-1,NULL,0)>0 || errno==EINTR) {}
#endif
    *fault=*fault?*fault:*shared; munmap(shared,len); if (waited<0 || error) return 78;
    *sig=interrupted && !*timed?interrupted:WIFSIGNALED(status)?WTERMSIG(status):0;
    return *timed?124:*sig?128+*sig:WEXITSTATUS(status);
}
