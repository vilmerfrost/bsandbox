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
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__APPLE__) && defined(__aarch64__)
#include <sandbox.h>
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
    *abi=*sec=0;
#ifdef __linux__
    *abi=syscall(SYS_landlock_create_ruleset,NULL,0,LANDLOCK_CREATE_RULESET_VERSION);
    *sec=syscall(SYS_seccomp,SECCOMP_GET_ACTION_AVAIL,0,&(unsigned){SECCOMP_RET_ERRNO})==0;
#endif
    struct utsname u; return uname(&u)?0:snprintf(buf,cap,"%s",u.release);
}
static char *next(char *s) { return s+strlen(s)+1; }
#ifdef __linux__
static int lock_paths(char *paths) {
    struct landlock_ruleset_attr set={.handled_access_fs=(1ULL<<15)-1};
    int fd=syscall(SYS_landlock_create_ruleset,&set,sizeof set,0);
    if (fd<0 || prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)) return -1;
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
    int out=syscall(SYS_pidfd_getfd,task,fd,0);
    close(task); return out;
}
extern int bs_offer(unsigned,int,void*,size_t,void*,size_t,void*,size_t,int,unsigned);
extern int bs_loopback(void*,size_t);
static void broker(int listener,char *rules,size_t nr) {
    struct seccomp_notif n={0};
    if (ioctl(listener,SECCOMP_IOCTL_NOTIF_RECV,&n)) return;
    struct seccomp_notif_resp r={.id=n.id,.error=-EPERM};
    if (n.data.nr==SYS_openat) {
        static char ledger[65536]; char name[PATH_MAX];
        struct iovec dst={name,sizeof name},src={(void*)n.data.args[1],sizeof name};
        ssize_t z=process_vm_readv(n.pid,&dst,1,&src,1,0);
        int f=z>0 && !ioctl(listener,SECCOMP_IOCTL_NOTIF_ID_VALID,&n.id)?bs_offer(n.pid,n.data.args[0],name,z,rules,nr,ledger,sizeof ledger,n.data.args[2],n.data.args[3]):-1;
        if (f>=0) {
            struct seccomp_notif_addfd a={.id=n.id,.srcfd=f,.flags=SECCOMP_ADDFD_FLAG_SEND,.newfd_flags=n.data.args[2]&O_CLOEXEC};
            int ok=ioctl(listener,SECCOMP_IOCTL_NOTIF_ADDFD,&a); close(f);
            if (ok>=0) return;
        } else { r.flags=SECCOMP_USER_NOTIF_FLAG_CONTINUE; r.error=0; }
        ioctl(listener,SECCOMP_IOCTL_NOTIF_SEND,&r); return;
    }
    struct sockaddr_storage ss={0}; size_t len=n.data.args[2];
    struct iovec here={&ss,len},there={(void*)n.data.args[1],len};
    if (len<=sizeof ss && process_vm_readv(n.pid,&here,1,&there,1,0)==(ssize_t)len &&
        bs_loopback(&ss,len)) {
        int s=duplicate(n.pid,n.data.args[0]);
        if (s>=0 && !ioctl(listener,SECCOMP_IOCTL_NOTIF_ID_VALID,&n.id)) {
            int flags=fcntl(s,F_GETFL);
            if (flags>=0 && !fcntl(s,F_SETFL,flags|O_NONBLOCK)) {
                r.error=connect(s,(struct sockaddr*)&ss,len)?-errno:0;
                if (r.error==-EINPROGRESS && !(flags&O_NONBLOCK)) {
                    struct pollfd p={s,POLLOUT,0}; int err; socklen_t sz=sizeof err;
                    if (poll(&p,1,1)>0 && !getsockopt(s,SOL_SOCKET,SO_ERROR,&err,&sz)) r.error=-err;
                }
                fcntl(s,F_SETFL,flags);
            }
        }
        if (s>=0) close(s);
    }
    ioctl(listener,SECCOMP_IOCTL_NOTIF_SEND,&r);
}
#endif
extern uint64_t bs_now(void);
static volatile sig_atomic_t interrupted;
static void stop(int s) { interrupted=s; }
static int setup_error(const char *step,const char *denial) {
    if (errno==EPERM || errno==EACCES) fprintf(stderr,"%s\n",denial); else perror(step);
    return 78;
}
#define fatal(step) _exit(setup_error(step,denial))
int bs_run(char *data,size_t size,char *rules,size_t nr,void *filter,size_t bytes,
           uint64_t ms,int flags,int *sig,int *timed,const char *denial) {
    if (!nr || (bytes && !filter)) return 78;
    for (int i=0;i<3;i++) if (fcntl(i,F_GETFD)<0 && open("/dev/null",O_RDWR)!=i) return setup_error("stdio",denial);
    struct sigaction action={.sa_handler=stop}; sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT,&action,NULL) || sigaction(SIGTERM,&action,NULL) || sigaction(SIGHUP,&action,NULL)) return setup_error("signals",denial);
    signal(SIGPIPE,SIG_IGN); signal(SIGCHLD,SIG_DFL);
    uint64_t start=bs_now();
#ifdef __linux__
    if (prctl(PR_SET_CHILD_SUBREAPER,1,0,0,0)) return setup_error("subreaper",denial);
#endif
    int pair[2],status=0,local=flags&4;
    char *tmp=next(data), *p=next(tmp), **env=calloc(size+2,sizeof(char*)), **args=env;
    if (!env || (local && socketpair(AF_UNIX,SOCK_STREAM,0,pair))) { int rc=setup_error("broker setup",denial); free(env); return rc; }
    while (*p) { *args++=p; p=next(p); }
    args++; p=next(p);
    for (int i=0;p<data+size;i++,p=next(p)) args[i]=p;
    pid_t pid=fork(),waited;
    if (!pid) {
        signal(SIGINT,SIG_DFL); signal(SIGTERM,SIG_DFL); signal(SIGHUP,SIG_DFL); signal(SIGPIPE,SIG_DFL);
        if ((setpgid(0,0) && (errno!=EPERM || getpgrp()!=getpid())) || chdir(data) || ((flags&1) && dup2(2,1)<0)) fatal("child setup");
        if (flags&2) ENV=env;
        if (*tmp && setenv("TMPDIR",tmp,1)) fatal("TMPDIR");
#ifdef __APPLE__
        DIR *d=opendir("/dev/fd"); if (!d) fatal("descriptor table");
        struct dirent *e; errno=0;
        while ((e=readdir(d))) {
            int fd=atoi(e->d_name);
            if (fd>2 && fd!=dirfd(d) && close(fd)) fatal("close");
        }
        if (errno || closedir(d)) fatal("descriptor cleanup");
        char *error=NULL; errno=0;
        if (sandbox_init(rules,0,&error)) {
            if (errno==EPERM || errno==EACCES) fatal("Seatbelt");
            fprintf(stderr,"Seatbelt: %s\n",error?error:strerror(errno)); _exit(78); }
#else
        if (local && dup2(pair[1],3)<0) fatal("broker");
        if (close_range(local?4:3,~0U,0)) fatal("close_range");
        if (lock_paths(rules)) fatal("Landlock");
        struct sock_fprog prog={.len=bytes/8,.filter=filter};
        int fd=syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,local?SECCOMP_FILTER_FLAG_NEW_LISTENER:0,&prog);
        if (fd<0) fatal("seccomp");
        if (local) {
            if (write(3,&fd,sizeof fd)!=sizeof fd || read(3,&fd,1)!=1) fatal("seccomp listener");
            close(3);
        }
#endif
        if (!*args) _exit(0);
        execvp(*args,args);
        int err=errno; perror("execvp"); _exit(err==ENOENT?127:126);
    }
    int saved=errno; free(env);
    if (pid<0) { if (local) { close(pair[0]); close(pair[1]); } errno=saved; return setup_error("fork",denial); }
    setpgid(pid,pid); // If the parent wins, Darwin may return EPERM to the already grouped child.
#ifdef __linux__
    int listener=-1,fd; if (local) { close(pair[1]);
        if (read(pair[0],&fd,sizeof fd)==sizeof fd) {
            if ((listener=duplicate(pid,fd))>=0) write(pair[0],"y",1); else setup_error("seccomp listener",denial); }
        close(pair[0]);
    }
#endif
    for (;;) {
        siginfo_t info={0};
        if ((waitid(P_PID,pid,&info,WEXITED|WNOWAIT|((ms||local)?WNOHANG:0)) && errno!=EINTR) || info.si_pid || interrupted) break;
        if (ms && bs_now()-start>=ms) { *timed=1; break; }
#ifdef __linux__
        struct pollfd poller={listener,POLLIN,0};
        if (poll(&poller,1,1)>0 && (poller.revents&POLLIN)) broker(listener,rules,nr);
#else
        usleep(500);
#endif
    }
    kill(-pid,SIGKILL); kill(pid,SIGKILL);
    do { waited=waitpid(pid,&status,0); } while (waited<0 && errno==EINTR);
#ifdef __linux__
    if (listener>=0) close(listener);
    while (waitpid(-1,NULL,0)>0 || errno==EINTR) {}
#endif
    if (waited<0) return 78;
    if (WIFSIGNALED(status)) *sig=WTERMSIG(status);
    return *timed?124:*sig?128+*sig:WEXITSTATUS(status);
}
