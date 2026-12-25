/* The inputs of a scan: files named on the command line, folders, wildcards, lists (SPEC D70). Only names and the first
 * bytes of files are looked at here; everything else happens in the sandboxed worker. */
#ifndef QS_APP_FILES_H
#define QS_APP_FILES_H
#include <windows.h>
#include <stdint.h>

#define PATH_CAP 4096 /* longer paths are reported as failed */

typedef struct file_list {
    wchar_t **v;          /* a member of an archive: "ARCHIVE!\\NAME" */
    uint32_t *arc;        /* a member: length of the archive's own path in v; 0: a file on disk */
    char **member;        /* a member: its place, "3" or "3/0" (SPEC D58) */
    uint64_t *size;       /* bytes, as far as they are known (hints: they share out the work) */
    uint64_t *open;       /* a member: bytes that must be unpacked before it can be read; a file on disk: 1 when it is an archive that is mapped, not read */
    uint32_t *rel;        /* where the path relative to the scanned folder starts; 0: a single file */
    uint32_t n, cap;
    uint32_t root;        /* rel for the paths being added */
    uint32_t unread_archives; /* archives of which some members could not be listed */
    uint32_t unread_dirs; /* folders that could not be listed: said aloud, never silently skipped */
    uint32_t empty;       /* empty program and key files passed over */
    uint32_t online;      /* files that are only in the cloud (OneDrive and the like): reading them would download them */
    uint32_t excluded;    /* files and folders left out by --exclude */
    uint32_t archives_out; /* archives in folders left out by --no-archives */
    int no_archives;
    const wchar_t **skip; /* the patterns of --exclude */
    uint32_t n_skip;
    int reports;          /* collect saved reports (*.json) instead of programs */
    int oom;
} file_list;

void list_add(file_list *l, const wchar_t *p);
void list_free(file_list *l);
/* every program, key and archive file below dir, in a fixed order; links and junctions are not followed */
void list_dir(file_list *l, const wchar_t *dir, int depth);
/* one argument: a file, a folder (everything below it) or a name with * and ? in its last part. 0, or why it cannot be used */
const char *list_arg(file_list *l, wchar_t *arg);
/* one name per line, UTF-8 (a byte order mark is fine), empty lines ignored; "-" is standard input. 0, or what went wrong */
const char *list_from(file_list *l, const wchar_t *file);

/* * and ? without regard to case; / and \ are the same */
int glob_match(const wchar_t *pattern, const wchar_t *s);

int is_archive(const wchar_t *ext); /* ext points into the path */
int is_program(const wchar_t *ext);
/* 1: begins like an archive (only asked when archive is set); 2: a program that may carry files (qs/carrier.h); 0: neither */
int has_members(const wchar_t *path, int archive);
/* Windows refuses paths of 260 characters and more unless they are absolute and start with \\?\ . Shorter ones are
 * returned as they are. NULL: out of memory. The caller frees it. */
wchar_t *os_path(const wchar_t *p);
HANDLE open_for(const wchar_t *path, DWORD access, DWORD share, SECURITY_ATTRIBUTES *sa, DWORD how, DWORD flags);
#endif
