#ifndef CAIRN_LIBC_STDIO_H
#define CAIRN_LIBC_STDIO_H

#include <stdarg.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef EOF
#  define EOF (-1)
#endif

#ifndef BUFSIZ
#  define BUFSIZ 512
#endif

#ifndef SEEK_SET
#  define SEEK_SET 0
#  define SEEK_CUR 1
#  define SEEK_END 2
#endif

#define _IOFBF 0
#define _IOLBF 1
#define _IONBF 2

#if defined(__GNUC__) || defined(__clang__)
#  define __CAIRN_FMT_PRINTF(a, b) __attribute__((format(printf, a, b)))
#  define __CAIRN_FMT_SCANF(a, b)  __attribute__((format(scanf, a, b)))
#else
#  define __CAIRN_FMT_PRINTF(a, b)
#  define __CAIRN_FMT_SCANF(a, b)
#endif

typedef struct __cairn_file FILE;

extern FILE *const stdin;
extern FILE *const stdout;
extern FILE *const stderr;

int   putchar(int c);
int   puts(const char *s);
int   fputc(int c, FILE *stream);
int   fputs(const char *s, FILE *stream);
int   getchar(void);
int   fgetc(FILE *stream);
char *fgets(char *s, int size, FILE *stream);
int   ungetc(int c, FILE *stream);

int printf(const char *fmt, ...) __CAIRN_FMT_PRINTF(1, 2);
int vprintf(const char *fmt, va_list ap);
int fprintf(FILE *stream, const char *fmt, ...) __CAIRN_FMT_PRINTF(2, 3);
int vfprintf(FILE *stream, const char *fmt, va_list ap);
int sprintf(char *str, const char *fmt, ...) __CAIRN_FMT_PRINTF(2, 3);
int vsprintf(char *str, const char *fmt, va_list ap);
int snprintf(char *str, size_t size, const char *fmt, ...) __CAIRN_FMT_PRINTF(3, 4);
int vsnprintf(char *str, size_t size, const char *fmt, va_list ap);

int sscanf(const char *str, const char *fmt, ...) __CAIRN_FMT_SCANF(2, 3);
int vsscanf(const char *str, const char *fmt, va_list ap);
int fscanf(FILE *stream, const char *fmt, ...) __CAIRN_FMT_SCANF(2, 3);

FILE  *fopen(const char *path, const char *mode);
FILE  *fdopen(int fd, const char *mode);
size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream);
size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream);
int    fclose(FILE *stream);
int    fseek(FILE *stream, long offset, int whence);
long   ftell(FILE *stream);
void   rewind(FILE *stream);
int    fflush(FILE *stream);
int    setvbuf(FILE *stream, char *buf, int mode, size_t size);
void   setbuf(FILE *stream, char *buf);
int    feof(FILE *stream);
int    ferror(FILE *stream);
void   clearerr(FILE *stream);
int    fileno(FILE *stream);
int    remove(const char *pathname);
int    rename(const char *oldpath, const char *newpath);
void   perror(const char *s);

#ifndef getc
#  define getc(stream) fgetc(stream)
#endif
#ifndef putc
#  define putc(c, stream) fputc((c), (stream))
#endif

#ifdef __cplusplus
}
#endif

#endif /* CAIRN_LIBC_STDIO_H */
