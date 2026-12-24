/* Test-only byte-forwarder for the isolated QEMU Linux guest.
 * Fixed 10.0.2.15:18765 -> 127.0.0.1:8765. No TLS termination,
 * command execution, configurable endpoints, logging, or host networking.
 * Per child: 240 seconds, 32 MiB each direction, at most 16 children.
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

enum { MAX_CHILDREN=16, BUF_SIZE=16384, TIME_LIMIT=240 };
static const uint64_t MAX_BYTES=32ULL*1024*1024;

struct direction {
    unsigned char data[BUF_SIZE];
    size_t pos, len;
    uint64_t total;
    int eof, finished;
};

static int nonblock(int fd) {
    int flags=fcntl(fd,F_GETFL);
    return flags>=0 && fcntl(fd,F_SETFL,flags|O_NONBLOCK)==0;
}
static int transient(void) { return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR; }

static int send_pending(struct direction *d,int dst) {
    if (d->pos==d->len) return 1;
    ssize_t n=write(dst,d->data+d->pos,d->len-d->pos);
    if (n>0) {
        d->pos+=(size_t)n;
        if(d->pos==d->len) d->pos=d->len=0;
        return 1;
    }
    return n<0 && transient();
}
static int receive(struct direction *d,int src) {
    if(d->eof || d->len) return 1;
    ssize_t n=read(src,d->data,sizeof(d->data));
    if(n==0) {d->eof=1;return 1;}
    if(n<0) return transient();
    if((uint64_t)n>MAX_BYTES-d->total) return 0;
    d->total+=(uint64_t)n;
    d->len=(size_t)n;
    d->pos=0;
    return 1;
}
static void finish(struct direction *d,int dst) {
    if(d->eof && !d->len && !d->finished) {
        (void)shutdown(dst,SHUT_WR);
        d->finished=1;
    }
}
static void forward(int a,int b) {
    struct direction ab={0},ba={0};
    if(!nonblock(a) || !nonblock(b)) return;
    while(!(ab.finished && ba.finished)) {
        struct pollfd p[2]={ {.fd=a,.events=0},{.fd=b,.events=0} };
        if(!ab.eof&&!ab.len) p[0].events|=POLLIN;
        if(ba.len>ba.pos) p[0].events|=POLLOUT;
        if(!ba.eof&&!ba.len) p[1].events|=POLLIN;
        if(ab.len>ab.pos) p[1].events|=POLLOUT;
        int rc=poll(p,2,1000);
        if(rc<0) {if(errno==EINTR)continue;return;}
        if(rc==0)continue;
        if((p[0].revents|p[1].revents)&(POLLERR|POLLNVAL))return;
        if((p[1].revents&POLLOUT)&&!send_pending(&ab,b))return;
        if((p[0].revents&POLLOUT)&&!send_pending(&ba,a))return;
        if((p[0].revents&(POLLIN|POLLHUP))&&!receive(&ab,a))return;
        if((p[1].revents&(POLLIN|POLLHUP))&&!receive(&ba,b))return;
        finish(&ab,b);finish(&ba,a);
    }
}
static void child(int client,int listener) {
    close(listener);
    alarm(TIME_LIMIT);
    int upstream=socket(AF_INET,SOCK_STREAM,0);
    if(upstream<0)_exit(1);
    struct sockaddr_in target={.sin_family=AF_INET,.sin_port=htons(8765)};
    if(inet_pton(AF_INET,"127.0.0.1",&target.sin_addr)!=1 ||
       connect(upstream,(struct sockaddr *)&target,sizeof(target))!=0) _exit(1);
    forward(client,upstream);
    close(upstream);close(client);_exit(0);
}
int main(void) {
    if(geteuid()==0)return 1; /* same private guest uid as actual relay */
    if(signal(SIGPIPE,SIG_IGN)==SIG_ERR)return 1;
    int listener=socket(AF_INET,SOCK_STREAM,0);
    if(listener<0)return 1;
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(18765)};
    if(inet_pton(AF_INET,"10.0.2.15",&addr.sin_addr)!=1 ||
       bind(listener,(struct sockaddr *)&addr,sizeof(addr))!=0 ||
       listen(listener,MAX_CHILDREN)!=0)return 1;
    unsigned active=0;
    for(;;) {
        while(waitpid(-1,0,WNOHANG)>0) if(active)active--;
        struct pollfd p={.fd=listener,.events=POLLIN};
        int rc=poll(&p,1,1000);
        if(rc<0){if(errno==EINTR)continue;return 1;}
        if(!rc)continue;
        if(!(p.revents&POLLIN))return 1;
        int fd=accept(listener,0,0);
        if(fd<0){if(errno==EINTR)continue;return 1;}
        if(active<MAX_CHILDREN) {
            pid_t pid=fork();
            if(pid==0)child(fd,listener);
            if(pid>0)active++;
        }
        close(fd);
    }
}
