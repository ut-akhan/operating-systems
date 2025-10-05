#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

struct ssp_process {
    int ssp_id;
    pid_t pid;
    int status;
    char* name;
};

static int next_ssp_id = 0;
#define MAX_PROCESSES 1024

#define MAX_ADOPTED 1024
struct ssp_process adopted[MAX_ADOPTED];
int next_adopted = 0;

struct ssp_process table[MAX_PROCESSES];

void ssp_init() {
    prctl(PR_SET_CHILD_SUBREAPER, 1);

    for (int i=0; i<MAX_PROCESSES; i++) {
        table[i].status = 0;
        table[i].name = NULL;
    }
    next_ssp_id = 0;
    next_adopted = 0;
}

void close_other_fds() {

    // open directory to see current fds
    DIR *dir = opendir("/proc/self/fd");

    if (!dir) {
        perror("opendir");
        return;
    }

    struct dirent *entry;
    int dirfd_fd = dirfd(dir); // FD for the open /proc/self/fd directory

    while ((entry = readdir(dir)) != NULL) {

        // check if type is DT_LNK
        if (entry->d_type != DT_LNK) {
            continue;
        }

        int curr_fd = atoi(entry->d_name);
        // check if it is fd 0, 1, 2, or the currently opened directory fd
        if (curr_fd <= 2 || curr_fd == dirfd_fd) {
            continue;
        } 

        close (curr_fd);
    }

    closedir(dir);

}

int ssp_create(char *const *argv, int fd0, int fd1, int fd2) {

    pid_t pid = fork();

    if (pid < 0) {
        return -1; // fork failed
    }

    if (pid == 0) {

        if (dup2(fd0, 0) == -1) perror("dup2 stdin");
        if (dup2(fd1, 1) == -1) perror("dup2 stdout");
        if (dup2(fd2, 2) == -1) perror("dup2 stderr");

        // close any extra fds that vscode has
        close_other_fds();

        if (fd0 > 2) close(fd0);
        if (fd1 > 2) close(fd1);
        if (fd2 > 2) close(fd2);

        execvp(argv[0], argv);
        _exit(errno);

    } else {

        int ssp_id = next_ssp_id++;

        table[ssp_id].ssp_id = ssp_id;
        table[ssp_id].pid = pid;
        table[ssp_id].status = -1;
        table[ssp_id].name = strdup(argv[0]);

        return ssp_id;
    }

    return -1;
}

int ssp_get_status(int ssp_id) {
    if (ssp_id < 0 || ssp_id >= next_ssp_id) return -1;

    pid_t pid = table[ssp_id].pid;
    int wstatus;

    // check if child exited without blocking
    pid_t ret = waitpid(pid, &wstatus, WNOHANG);
    if (ret > 0) {
        if (WIFEXITED(wstatus))
            table[ssp_id].status = WEXITSTATUS(wstatus);
        else if (WIFSIGNALED(wstatus))
            table[ssp_id].status = 128 + WTERMSIG(wstatus);
    }

    return table[ssp_id].status;

}

void ssp_send_signal(int ssp_id, int signum) {
    // check for invalid id
    if (ssp_id < 0 || ssp_id >= next_ssp_id) return;

    // send signal only if process is running
    if (table[ssp_id].status == -1) {

        pid_t ssp_pid = table[ssp_id].pid;

        kill(ssp_pid, signum);

    }

}

void ssp_wait() {
    int wstatus;
    pid_t finished_pid;

    // keep reaping children until none are left
    while ((finished_pid = waitpid(-1, &wstatus, 0)) > 0) {
        // first, try to find in normal table
        bool found = false;
        for (int i = 0; i < next_ssp_id; i++) {
            if (table[i].pid == finished_pid) {
                if (WIFEXITED(wstatus)) {
                    table[i].status = WEXITSTATUS(wstatus);
                } else if (WIFSIGNALED(wstatus)) {
                    table[i].status = 128 + WTERMSIG(wstatus);
                }
                found = true;
                break;
            }
        }

        // If not found, this is an adopted/orphan process
        if (!found && next_adopted < MAX_ADOPTED) {
            adopted[next_adopted].pid = finished_pid;
            adopted[next_adopted].status = (WIFEXITED(wstatus)) ? WEXITSTATUS(wstatus)
                                                                : 128 + WTERMSIG(wstatus);
            adopted[next_adopted].name = strdup("<unknown>");
            next_adopted++;
        }
    }

}

void ssp_print() {
    int wstatus;
    pid_t finished_pid;

    // reap any orphaned children without blocking
    while ((finished_pid = waitpid(-1, &wstatus, WNOHANG)) > 0) {
        bool found = false;

        // check normal table first
        for (int i = 0; i < next_ssp_id; i++) {
            if (table[i].pid == finished_pid) {
                if (WIFEXITED(wstatus)) {
                    table[i].status = WEXITSTATUS(wstatus);
                } else if (WIFSIGNALED(wstatus)) {
                    table[i].status = 128 + WTERMSIG(wstatus);
                }
                found = true;
                break;
            }
        }

        // if not found, it's an adopted/orphan process
        if (!found && next_adopted < MAX_ADOPTED) {
            adopted[next_adopted].pid = finished_pid;
            adopted[next_adopted].status = (WIFEXITED(wstatus)) ? WEXITSTATUS(wstatus)
                                                                : 128 + WTERMSIG(wstatus);
            adopted[next_adopted].name = strdup("<unknown>");
            next_adopted++;
        }
    }

    // compute longest name for proper padding
    int longest_name = 3; // at least 3 to match "CMD"
    for (int i = 0; i < next_ssp_id; i++) {
        int len = strlen(table[i].name);
        if (len > longest_name) longest_name = len;
    }
    for (int i = 0; i < next_adopted; i++) {
        int len = strlen(adopted[i].name);
        if (len > longest_name) longest_name = len;
    }

    // header
    printf("%7s %-*s %s\n", "PID", longest_name, "CMD", "STATUS");

    // print normal processes
    for (int i = 0; i < next_ssp_id; i++) {
        printf("%7d %-*s %d\n", table[i].pid, longest_name, table[i].name, table[i].status);
    }

    // print adopted/orphan processes
    for (int i = 0; i < next_adopted; i++) {
        printf("%7d %-*s %d\n", adopted[i].pid, longest_name, adopted[i].name, adopted[i].status);
    }

    fflush(stdout);
}