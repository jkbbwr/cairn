#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "cairn_app.h"
#include "sqlite3.h"

/*
 * Native L0 SQLite 3 CLI for Cairn OS (`sqlite3.elf`).
 *
 * Supported invocations:
 *   sqlite3 [options] [db] [sql...]
 *   sqlite3 :memory: "SELECT 1+1;"
 *   sqlite3 /ext4/app.db "CREATE TABLE t(x); INSERT INTO t VALUES(42); SELECT * FROM t;"
 *   sqlite3 store:mydb "SELECT * FROM items;"
 *   sqlite3 [db]                     Interactive REPL (`sqlite> ` prompt)
 *   sqlite3 --help / -h              Usage summary
 *   sqlite3 --version / -V           SQLite & Cairn VFS version
 */

/* Self-describing native L0 Cairn ABI marker read by `cairn-std::elf`. */
#if defined(__ELF__)
__attribute__((used, section(".rodata.cairn.abi")))
#else
__attribute__((unused))
#endif
static const char CAIRN_ABI_LAYER_TAG[16] = {
    'C', 'A', 'I', 'R', 'N', '_', 'A', 'B', 'I', '\0', 'N', '0', '\0', '\0', '\0', '\0'
};

typedef enum {
    OUT_MODE_LIST  = 0,
    OUT_MODE_TABLE = 1,
    OUT_MODE_CSV   = 2,
    OUT_MODE_LINE  = 3
} out_mode_t;

typedef struct {
    sqlite3   *db;
    char       db_name[256];
    out_mode_t mode;
    int        headers;
    int        readonly;
    char       separator[16];
    char       nullvalue[32];
} cli_state_t;

/* -------------------------------------------------------------------------
 * Console output helpers
 * ------------------------------------------------------------------------- */

static void out_write(const char *s, size_t n) {
    size_t off = 0U;
    while (off < n) {
        int64_t rc = cairn_write((const uint8_t *)(s + off), n - off);
        if (rc <= 0) {
            break;
        }
        off += (size_t)rc;
    }
}

static void out_str(const char *s) {
    if (s != NULL) {
        out_write(s, strlen(s));
    }
}

static void out_char(char c) {
    out_write(&c, 1U);
}

static void out_repeat(char c, size_t count) {
    char buf[64];
    memset(buf, (unsigned char)c, sizeof(buf));
    while (count > 0U) {
        size_t chunk = (count < sizeof(buf)) ? count : sizeof(buf);
        out_write(buf, chunk);
        count -= chunk;
    }
}

/* -------------------------------------------------------------------------
 * Interactive console line reader (with echo, backspace, Ctrl-C, Ctrl-D)
 * ------------------------------------------------------------------------- */

#define RX_BUF_CAP 64U
static uint8_t s_rx_buf[RX_BUF_CAP];
static size_t  s_rx_head = 0U;
static size_t  s_rx_tail = 0U;
static uint8_t s_rx_last_was_cr = 0U;

static int rx_getchar(void) {
    for (;;) {
        if (s_rx_head < s_rx_tail) {
            uint8_t c = s_rx_buf[s_rx_head++];
            if (c == '\n' && s_rx_last_was_cr) {
                s_rx_last_was_cr = 0U;
                continue;
            }
            s_rx_last_was_cr = (c == '\r') ? 1U : 0U;
            return (c == '\r') ? '\n' : (int)c;
        }
        s_rx_head = 0U;
        s_rx_tail = 0U;
        int64_t n = cairn_read(s_rx_buf, sizeof(s_rx_buf));
        if (n > 0) {
            s_rx_tail = (size_t)n;
            continue;
        }
        if (n == 0 || n == CAIRN_ERR_AGAIN) {
            cairn_sleep_ms(5U);
            continue;
        }
        return -1; /* EOF / closed */
    }
}

/*
 * Reads one line into `buf[0..cap]`.
 * Returns:
 *   >= 0 : line length (excluding NUL)
 *   -1   : EOF / Ctrl-D on empty line
 *   -2   : Ctrl-C interrupt
 */
static int read_repl_line(const char *prompt, char *buf, size_t cap) {
    out_str(prompt);
    (void)cairn_flush();

    size_t len = 0U;
    for (;;) {
        int ch = rx_getchar();
        if (ch < 0) {
            if (len == 0U) {
                return -1;
            }
            buf[len] = '\0';
            out_char('\n');
            (void)cairn_flush();
            return (int)len;
        }
        if (ch == 0x04) { /* Ctrl-D */
            if (len == 0U) {
                out_char('\n');
                (void)cairn_flush();
                return -1;
            }
            continue;
        }
        if (ch == 0x03) { /* Ctrl-C */
            out_str("^C\n");
            (void)cairn_flush();
            return -2;
        }
        if (ch == '\n') {
            out_char('\n');
            (void)cairn_flush();
            buf[len] = '\0';
            return (int)len;
        }
        if (ch == '\b' || ch == 0x7f) {
            if (len > 0U) {
                --len;
                out_str("\b \b");
                (void)cairn_flush();
            }
            continue;
        }
        if (ch == 0x1b) {
            /* Swallow simple ANSI escape sequence (e.g., arrow keys) cleanly. */
            int n1 = rx_getchar();
            if (n1 == '[') {
                (void)rx_getchar();
            }
            continue;
        }
        if (ch >= 0x20 && ch < 0x7f && len + 1U < cap) {
            buf[len++] = (char)ch;
            out_char((char)ch);
            (void)cairn_flush();
        }
    }
}

/* -------------------------------------------------------------------------
 * Result formatting (list, csv, table, line)
 * ------------------------------------------------------------------------- */

static void print_csv_field(const char *val) {
    int needs_quote = 0;
    for (const char *p = val; *p != '\0'; ++p) {
        if (*p == ',' || *p == '"' || *p == '\n' || *p == '\r') {
            needs_quote = 1;
            break;
        }
    }
    if (!needs_quote) {
        out_str(val);
        return;
    }
    out_char('"');
    for (const char *p = val; *p != '\0'; ++p) {
        if (*p == '"') {
            out_str("\"\"");
        } else {
            out_char(*p);
        }
    }
    out_char('"');
}

typedef struct {
    char **cells;
    size_t ncols;
    size_t nrows;
    size_t row_cap;
    size_t *widths;
    char **headers;
} table_buf_t;

static void table_buf_free(table_buf_t *tb) {
    if (tb->headers != NULL) {
        for (size_t c = 0U; c < tb->ncols; ++c) {
            free(tb->headers[c]);
        }
        free(tb->headers);
    }
    if (tb->cells != NULL) {
        size_t total = tb->nrows * tb->ncols;
        for (size_t i = 0U; i < total; ++i) {
            free(tb->cells[i]);
        }
        free(tb->cells);
    }
    free(tb->widths);
    memset(tb, 0, sizeof(*tb));
}

static void table_print_border(const size_t *widths, size_t ncols) {
    out_char('+');
    for (size_t c = 0U; c < ncols; ++c) {
        out_repeat('-', widths[c] + 2U);
        out_char('+');
    }
    out_char('\n');
}

static void table_print_row(char *const *row, const size_t *widths, size_t ncols) {
    out_char('|');
    for (size_t c = 0U; c < ncols; ++c) {
        const char *val = (row[c] != NULL) ? row[c] : "";
        size_t len = strlen(val);
        out_char(' ');
        out_str(val);
        if (widths[c] > len) {
            out_repeat(' ', widths[c] - len);
        }
        out_str(" |");
    }
    out_char('\n');
}

static int exec_single_stmt(cli_state_t *st, sqlite3_stmt *stmt) {
    int ncols = sqlite3_column_count(stmt);
    if (ncols == 0) {
        int rc = sqlite3_step(stmt);
        if (rc != SQLITE_DONE) {
            out_str("Error: ");
            out_str(sqlite3_errmsg(st->db));
            out_char('\n');
            return 1;
        }
        return 0;
    }

    if (st->mode == OUT_MODE_TABLE) {
        table_buf_t tb;
        memset(&tb, 0, sizeof(tb));
        tb.ncols = (size_t)ncols;
        tb.widths = (size_t *)calloc(tb.ncols, sizeof(size_t));
        tb.headers = (char **)calloc(tb.ncols, sizeof(char *));
        if (tb.widths == NULL || tb.headers == NULL) {
            table_buf_free(&tb);
            out_str("Error: out of memory\n");
            return 1;
        }
        for (int c = 0; c < ncols; ++c) {
            const char *name = sqlite3_column_name(stmt, c);
            if (name == NULL) {
                name = "";
            }
            tb.headers[c] = strdup(name);
            if (st->headers) {
                tb.widths[c] = strlen(name);
            }
        }

        int rc;
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            if (tb.nrows >= tb.row_cap) {
                size_t next_cap = (tb.row_cap == 0U) ? 16U : (tb.row_cap * 2U);
                char **next = (char **)realloc(tb.cells, next_cap * tb.ncols * sizeof(char *));
                if (next == NULL) {
                    table_buf_free(&tb);
                    out_str("Error: out of memory\n");
                    return 1;
                }
                tb.cells = next;
                tb.row_cap = next_cap;
            }
            char **row = &tb.cells[tb.nrows * tb.ncols];
            for (int c = 0; c < ncols; ++c) {
                const char *txt = (const char *)sqlite3_column_text(stmt, c);
                const char *val = (txt != NULL) ? txt : st->nullvalue;
                row[c] = strdup(val);
                size_t vlen = strlen(val);
                if (vlen > tb.widths[c]) {
                    tb.widths[c] = vlen;
                }
            }
            tb.nrows++;
        }

        if (rc != SQLITE_DONE) {
            table_buf_free(&tb);
            out_str("Error: ");
            out_str(sqlite3_errmsg(st->db));
            out_char('\n');
            return 1;
        }

        if (tb.nrows > 0U || st->headers) {
            table_print_border(tb.widths, tb.ncols);
            if (st->headers) {
                table_print_row(tb.headers, tb.widths, tb.ncols);
                table_print_border(tb.widths, tb.ncols);
            }
            for (size_t r = 0U; r < tb.nrows; ++r) {
                table_print_row(&tb.cells[r * tb.ncols], tb.widths, tb.ncols);
            }
            if (tb.nrows > 0U) {
                table_print_border(tb.widths, tb.ncols);
            }
        }
        table_buf_free(&tb);
        return 0;
    }

    /* Streaming modes: LIST, CSV, LINE */
    int printed_header = 0;
    size_t row_idx = 0U;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (st->mode == OUT_MODE_LINE) {
            if (row_idx > 0U) {
                out_char('\n');
            }
            for (int c = 0; c < ncols; ++c) {
                const char *name = sqlite3_column_name(stmt, c);
                const char *txt = (const char *)sqlite3_column_text(stmt, c);
                out_str(name != NULL ? name : "");
                out_str(" = ");
                out_str(txt != NULL ? txt : st->nullvalue);
                out_char('\n');
            }
            row_idx++;
            continue;
        }

        if (st->headers && !printed_header) {
            for (int c = 0; c < ncols; ++c) {
                if (c > 0) {
                    out_str(st->mode == OUT_MODE_CSV ? "," : st->separator);
                }
                const char *name = sqlite3_column_name(stmt, c);
                if (name == NULL) {
                    name = "";
                }
                if (st->mode == OUT_MODE_CSV) {
                    print_csv_field(name);
                } else {
                    out_str(name);
                }
            }
            out_char('\n');
            printed_header = 1;
        }

        for (int c = 0; c < ncols; ++c) {
            if (c > 0) {
                out_str(st->mode == OUT_MODE_CSV ? "," : st->separator);
            }
            const char *txt = (const char *)sqlite3_column_text(stmt, c);
            const char *val = (txt != NULL) ? txt : st->nullvalue;
            if (st->mode == OUT_MODE_CSV) {
                print_csv_field(val);
            } else {
                out_str(val);
            }
        }
        out_char('\n');
        row_idx++;
    }

    if (rc != SQLITE_DONE) {
        out_str("Error: ");
        out_str(sqlite3_errmsg(st->db));
        out_char('\n');
        return 1;
    }
    return 0;
}

static int exec_sql_string(cli_state_t *st, const char *sql) {
    const char *cur = sql;
    int err = 0;

    while (cur != NULL && *cur != '\0') {
        while (isspace((unsigned char)*cur)) {
            ++cur;
        }
        if (*cur == '\0') {
            break;
        }

        sqlite3_stmt *stmt = NULL;
        const char *tail = NULL;
        int rc = sqlite3_prepare_v2(st->db, cur, -1, &stmt, &tail);
        if (rc != SQLITE_OK) {
            out_str("Parse error: ");
            out_str(sqlite3_errmsg(st->db));
            out_char('\n');
            err = 1;
            break;
        }
        if (stmt != NULL) {
            if (exec_single_stmt(st, stmt) != 0) {
                err = 1;
                sqlite3_finalize(stmt);
                break;
            }
            sqlite3_finalize(stmt);
        }
        if (tail == cur) {
            break;
        }
        cur = tail;
    }

    (void)cairn_flush();
    return err;
}

/* -------------------------------------------------------------------------
 * Database open helper & dot commands
 * ------------------------------------------------------------------------- */

static int open_database(cli_state_t *st, const char *path) {
    if (st->db != NULL) {
        sqlite3_close(st->db);
        st->db = NULL;
    }

    int flags = st->readonly
        ? SQLITE_OPEN_READONLY
        : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);

    int rc = sqlite3_open_v2(path, &st->db, flags, "cairn");
    if (rc != SQLITE_OK) {
        out_str("Error: unable to open database \"");
        out_str(path);
        out_str("\": ");
        out_str(st->db != NULL ? sqlite3_errmsg(st->db) : sqlite3_errstr(rc));
        out_char('\n');
        if (st->db != NULL) {
            sqlite3_close(st->db);
            st->db = NULL;
        }
        return 1;
    }

    size_t len = strlen(path);
    if (len >= sizeof(st->db_name)) {
        len = sizeof(st->db_name) - 1U;
    }
    memcpy(st->db_name, path, len);
    st->db_name[len] = '\0';
    return 0;
}

static void print_dot_help(void) {
    out_str(
        ".databases             List names and files of attached databases\n"
        ".exit                  Exit this program\n"
        ".headers on|off        Turn display of headers on or off\n"
        ".help                  Show this help message\n"
        ".mode MODE             Set output mode (list, table, csv, line)\n"
        ".nullvalue STRING      Use STRING in place of NULL values\n"
        ".open FILENAME         Close existing database and reopen FILENAME\n"
        ".quit                  Exit this program\n"
        ".schema [PATTERN]      Show CREATE statements matching PATTERN\n"
        ".separator COL         Change column separator for list mode\n"
        ".tables [PATTERN]      List names of tables matching LIKE pattern\n"
        ".version               Show SQLite version and Cairn VFS info\n"
    );
}

/*
 * Executes a dot command.
 * Returns:
 *   0  -> handled cleanly
 *   1  -> error
 *  -1  -> request exit (.quit / .exit)
 */
static int handle_dot_command(cli_state_t *st, const char *line) {
    char cmd[32];
    char arg[256];
    cmd[0] = '\0';
    arg[0] = '\0';

    const char *p = line;
    while (isspace((unsigned char)*p)) {
        ++p;
    }
    size_t ci = 0U;
    while (*p != '\0' && !isspace((unsigned char)*p) && ci + 1U < sizeof(cmd)) {
        cmd[ci++] = (char)tolower((unsigned char)*p++);
    }
    cmd[ci] = '\0';

    while (isspace((unsigned char)*p)) {
        ++p;
    }
    size_t ai = 0U;
    while (*p != '\0' && ai + 1U < sizeof(arg)) {
        arg[ai++] = *p++;
    }
    while (ai > 0U && isspace((unsigned char)arg[ai - 1U])) {
        --ai;
    }
    arg[ai] = '\0';

    if (strcmp(cmd, ".quit") == 0 || strcmp(cmd, ".exit") == 0) {
        return -1;
    }
    if (strcmp(cmd, ".help") == 0) {
        print_dot_help();
        return 0;
    }
    if (strcmp(cmd, ".version") == 0) {
        out_str("SQLite ");
        out_str(sqlite3_libversion());
        out_str(" (Cairn OS native VFS: cairn)\n");
        return 0;
    }
    if (strcmp(cmd, ".headers") == 0 || strcmp(cmd, ".header") == 0) {
        if (strcasecmp(arg, "on") == 0 || strcmp(arg, "1") == 0) {
            st->headers = 1;
            return 0;
        }
        if (strcasecmp(arg, "off") == 0 || strcmp(arg, "0") == 0) {
            st->headers = 0;
            return 0;
        }
        out_str("Usage: .headers on|off\n");
        return 1;
    }
    if (strcmp(cmd, ".mode") == 0) {
        if (arg[0] == '\0') {
            out_str("current output mode: ");
            switch (st->mode) {
                case OUT_MODE_LIST:  out_str("list\n");  break;
                case OUT_MODE_TABLE: out_str("table\n"); break;
                case OUT_MODE_CSV:   out_str("csv\n");   break;
                case OUT_MODE_LINE:  out_str("line\n");  break;
            }
            return 0;
        }
        if (strcasecmp(arg, "list") == 0) {
            st->mode = OUT_MODE_LIST;
            return 0;
        }
        if (strcasecmp(arg, "table") == 0 || strcasecmp(arg, "box") == 0) {
            st->mode = OUT_MODE_TABLE;
            st->headers = 1;
            return 0;
        }
        if (strcasecmp(arg, "csv") == 0) {
            st->mode = OUT_MODE_CSV;
            return 0;
        }
        if (strcasecmp(arg, "line") == 0) {
            st->mode = OUT_MODE_LINE;
            return 0;
        }
        out_str("Error: unsupported mode (expected list, table, csv, or line)\n");
        return 1;
    }
    if (strcmp(cmd, ".separator") == 0) {
        if (arg[0] == '\0') {
            out_str("Usage: .separator COL\n");
            return 1;
        }
        size_t len = strlen(arg);
        if (len >= sizeof(st->separator)) {
            len = sizeof(st->separator) - 1U;
        }
        memcpy(st->separator, arg, len);
        st->separator[len] = '\0';
        return 0;
    }
    if (strcmp(cmd, ".nullvalue") == 0) {
        size_t len = strlen(arg);
        if (len >= sizeof(st->nullvalue)) {
            len = sizeof(st->nullvalue) - 1U;
        }
        memcpy(st->nullvalue, arg, len);
        st->nullvalue[len] = '\0';
        return 0;
    }
    if (strcmp(cmd, ".open") == 0) {
        const char *target = (arg[0] != '\0') ? arg : ":memory:";
        return open_database(st, target);
    }
    if (strcmp(cmd, ".databases") == 0) {
        out_str("main: ");
        out_str(st->db_name);
        out_char('\n');
        return 0;
    }
    if (strcmp(cmd, ".tables") == 0) {
        const char *sql = (arg[0] != '\0')
            ? "SELECT name FROM sqlite_master WHERE type IN ('table','view') "
              "AND name NOT LIKE 'sqlite_%' AND name LIKE ?1 ORDER BY 1;"
            : "SELECT name FROM sqlite_master WHERE type IN ('table','view') "
              "AND name NOT LIKE 'sqlite_%' ORDER BY 1;";
        sqlite3_stmt *stmt = NULL;
        if (sqlite3_prepare_v2(st->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
            out_str("Error: ");
            out_str(sqlite3_errmsg(st->db));
            out_char('\n');
            return 1;
        }
        if (arg[0] != '\0') {
            sqlite3_bind_text(stmt, 1, arg, -1, SQLITE_TRANSIENT);
        }
        int first = 1;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *name = (const char *)sqlite3_column_text(stmt, 0);
            if (name != NULL) {
                if (!first) {
                    out_str("  ");
                }
                out_str(name);
                first = 0;
            }
        }
        if (!first) {
            out_char('\n');
        }
        sqlite3_finalize(stmt);
        return 0;
    }
    if (strcmp(cmd, ".schema") == 0) {
        const char *sql = (arg[0] != '\0')
            ? "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name LIKE ?1 "
              "ORDER BY tbl_name, type DESC, name;"
            : "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL "
              "ORDER BY tbl_name, type DESC, name;";
        sqlite3_stmt *stmt = NULL;
        if (sqlite3_prepare_v2(st->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
            out_str("Error: ");
            out_str(sqlite3_errmsg(st->db));
            out_char('\n');
            return 1;
        }
        if (arg[0] != '\0') {
            sqlite3_bind_text(stmt, 1, arg, -1, SQLITE_TRANSIENT);
        }
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *ddl = (const char *)sqlite3_column_text(stmt, 0);
            if (ddl != NULL) {
                out_str(ddl);
                out_str(";\n");
            }
        }
        sqlite3_finalize(stmt);
        return 0;
    }

    out_str("Error: unknown command '");
    out_str(cmd);
    out_str("'. Enter \".help\" for help\n");
    return 1;
}

/* -------------------------------------------------------------------------
 * Interactive REPL loop
 * ------------------------------------------------------------------------- */

static int run_repl(cli_state_t *st) {
    out_str("SQLite version ");
    out_str(sqlite3_libversion());
    out_str(" (Cairn OS)\nConnected to: ");
    out_str(st->db_name);
    out_str("\nEnter \".help\" for usage hints.\n");
    (void)cairn_flush();

    char line[1024];
    char *accum = NULL;
    size_t accum_len = 0U;
    size_t accum_cap = 0U;

    for (;;) {
        const char *prompt = (accum_len == 0U) ? "sqlite> " : "   ...> ";
        int n = read_repl_line(prompt, line, sizeof(line));
        if (n == -1) {
            break;
        }
        if (n == -2) {
            accum_len = 0U;
            if (accum != NULL) {
                accum[0] = '\0';
            }
            continue;
        }

        const char *trim = line;
        while (isspace((unsigned char)*trim)) {
            ++trim;
        }

        /* Dot commands only recognized at start of a fresh statement. */
        if (accum_len == 0U && trim[0] == '.') {
            int rc = handle_dot_command(st, trim);
            (void)cairn_flush();
            if (rc < 0) {
                break;
            }
            continue;
        }

        if (accum_len == 0U && trim[0] == '\0') {
            continue;
        }

        size_t add_len = (size_t)n;
        size_t needed = accum_len + add_len + 2U;
        if (needed > accum_cap) {
            size_t next_cap = (accum_cap == 0U) ? 1024U : accum_cap;
            while (next_cap < needed) {
                next_cap *= 2U;
            }
            char *next = (char *)realloc(accum, next_cap);
            if (next == NULL) {
                out_str("Error: out of memory\n");
                accum_len = 0U;
                continue;
            }
            accum = next;
            accum_cap = next_cap;
        }

        memcpy(accum + accum_len, line, add_len);
        accum_len += add_len;
        accum[accum_len++] = '\n';
        accum[accum_len] = '\0';

        if (sqlite3_complete(accum)) {
            (void)exec_sql_string(st, accum);
            accum_len = 0U;
            accum[0] = '\0';
        }
    }

    free(accum);
    return 0;
}

/* -------------------------------------------------------------------------
 * CLI argument parsing & Cairn entry point
 * ------------------------------------------------------------------------- */

static int is_prog_name_arg0(const char *arg0) {
    if (arg0 == NULL) {
        return 0;
    }
    const char *base = strrchr(arg0, '/');
    base = (base != NULL) ? (base + 1) : arg0;
    return strcmp(base, "sqlite3") == 0
        || strcmp(base, "sqlite3.elf") == 0
        || strcmp(base, "sqlite") == 0
        || strcmp(base, "sqlite.elf") == 0;
}

static void print_usage(void) {
    out_str(
        "Usage: sqlite3 [options] [database] [SQL...]\n"
        "\n"
        "Database targets:\n"
        "  :memory:             In-memory database (default if omitted)\n"
        "  /path/to/file.db     Cairn filesystem (/tmp, /ext4, /fat, /host)\n"
        "  store:<name>         Native cairn-store CoW object\n"
        "  <name>               Native cairn-store CoW object (bare name)\n"
        "\n"
        "Options:\n"
        "  -header, -headers    Turn column headers on\n"
        "  -noheader            Turn column headers off\n"
        "  -list                Pipe-delimited output (default)\n"
        "  -table, -box         Aligned ASCII table output\n"
        "  -csv                 RFC 4180 CSV output\n"
        "  -line                One value per line output\n"
        "  -separator SEP       Set column separator for list mode\n"
        "  -nullvalue STR       Set string printed for NULL values\n"
        "  -readonly            Open database read-only\n"
        "  -cmd COMMAND         Run COMMAND/SQL before processing arguments\n"
        "  -V, --version        Show SQLite version\n"
        "  -h, --help           Show this help message\n"
    );
}

int cairn_main(int argc, const char **argv) {
    int i = 0;
    if (argc > 0 && is_prog_name_arg0(argv[0])) {
        i = 1;
    }

    cli_state_t st;
    memset(&st, 0, sizeof(st));
    st.mode = OUT_MODE_LIST;
    st.headers = 0;
    st.readonly = 0;
    strcpy(st.separator, "|");
    st.nullvalue[0] = '\0';

    const char *pre_cmds[CAIRN_LAUNCH_MAX_ARGS];
    int n_pre_cmds = 0;

    while (i < argc && argv[i][0] == '-' && argv[i][1] != '\0') {
        const char *opt = argv[i];
        if (strcmp(opt, "--") == 0) {
            ++i;
            break;
        }
        if (strcmp(opt, "-h") == 0 || strcmp(opt, "--help") == 0 || strcmp(opt, "-help") == 0) {
            print_usage();
            (void)cairn_flush();
            return 0;
        }
        if (strcmp(opt, "-V") == 0 || strcmp(opt, "--version") == 0 || strcmp(opt, "-version") == 0) {
            out_str("SQLite ");
            out_str(sqlite3_libversion());
            out_str(" (Cairn OS native VFS: cairn)\n");
            (void)cairn_flush();
            return 0;
        }
        if (strcmp(opt, "-header") == 0 || strcmp(opt, "-headers") == 0 || strcmp(opt, "--header") == 0) {
            st.headers = 1;
            ++i;
            continue;
        }
        if (strcmp(opt, "-noheader") == 0 || strcmp(opt, "--noheader") == 0) {
            st.headers = 0;
            ++i;
            continue;
        }
        if (strcmp(opt, "-list") == 0 || strcmp(opt, "--list") == 0) {
            st.mode = OUT_MODE_LIST;
            ++i;
            continue;
        }
        if (strcmp(opt, "-table") == 0 || strcmp(opt, "--table") == 0 || strcmp(opt, "-box") == 0) {
            st.mode = OUT_MODE_TABLE;
            st.headers = 1;
            ++i;
            continue;
        }
        if (strcmp(opt, "-csv") == 0 || strcmp(opt, "--csv") == 0) {
            st.mode = OUT_MODE_CSV;
            ++i;
            continue;
        }
        if (strcmp(opt, "-line") == 0 || strcmp(opt, "--line") == 0) {
            st.mode = OUT_MODE_LINE;
            ++i;
            continue;
        }
        if (strcmp(opt, "-readonly") == 0 || strcmp(opt, "--readonly") == 0) {
            st.readonly = 1;
            ++i;
            continue;
        }
        if (strcmp(opt, "-separator") == 0 || strcmp(opt, "--separator") == 0) {
            if (i + 1 >= argc) {
                out_str("sqlite3: -separator requires an argument\n");
                (void)cairn_flush();
                return 2;
            }
            size_t len = strlen(argv[i + 1]);
            if (len >= sizeof(st.separator)) {
                len = sizeof(st.separator) - 1U;
            }
            memcpy(st.separator, argv[i + 1], len);
            st.separator[len] = '\0';
            i += 2;
            continue;
        }
        if (strcmp(opt, "-nullvalue") == 0 || strcmp(opt, "--nullvalue") == 0) {
            if (i + 1 >= argc) {
                out_str("sqlite3: -nullvalue requires an argument\n");
                (void)cairn_flush();
                return 2;
            }
            size_t len = strlen(argv[i + 1]);
            if (len >= sizeof(st.nullvalue)) {
                len = sizeof(st.nullvalue) - 1U;
            }
            memcpy(st.nullvalue, argv[i + 1], len);
            st.nullvalue[len] = '\0';
            i += 2;
            continue;
        }
        if (strcmp(opt, "-cmd") == 0 || strcmp(opt, "--cmd") == 0) {
            if (i + 1 >= argc) {
                out_str("sqlite3: -cmd requires an argument\n");
                (void)cairn_flush();
                return 2;
            }
            if (n_pre_cmds < (int)CAIRN_LAUNCH_MAX_ARGS) {
                pre_cmds[n_pre_cmds++] = argv[i + 1];
            }
            i += 2;
            continue;
        }
        out_str("sqlite3: unknown option '");
        out_str(opt);
        out_str("' (use --help)\n");
        (void)cairn_flush();
        return 2;
    }

    const char *db_path = ":memory:";
    if (i < argc) {
        db_path = argv[i++];
    }

    if (sqlite3_initialize() != SQLITE_OK) {
        out_str("sqlite3: failed to initialize SQLite engine\n");
        (void)cairn_flush();
        return 1;
    }

    int exit_code = 0;
    if (open_database(&st, db_path) != 0) {
        sqlite3_shutdown();
        (void)cairn_flush();
        return 1;
    }

    for (int c = 0; c < n_pre_cmds; ++c) {
        const char *cmd = pre_cmds[c];
        while (isspace((unsigned char)*cmd)) {
            ++cmd;
        }
        int rc = (cmd[0] == '.') ? handle_dot_command(&st, cmd) : exec_sql_string(&st, cmd);
        if (rc < 0) {
            goto cleanup;
        }
        if (rc != 0) {
            exit_code = 1;
            goto cleanup;
        }
    }

    if (i < argc) {
        /* Non-interactive one-shot execution of SQL / dot-command arguments */
        for (; i < argc; ++i) {
            const char *sql = argv[i];
            const char *trim = sql;
            while (isspace((unsigned char)*trim)) {
                ++trim;
            }
            int rc = (trim[0] == '.')
                ? handle_dot_command(&st, trim)
                : exec_sql_string(&st, sql);
            if (rc < 0) {
                break;
            }
            if (rc != 0) {
                exit_code = 1;
                break;
            }
        }
    } else {
        /* Interactive REPL */
        exit_code = run_repl(&st);
    }

cleanup:
    if (st.db != NULL) {
        int close_rc = sqlite3_close(st.db);
        if (close_rc != SQLITE_OK && exit_code == 0) {
            exit_code = 1;
        }
        st.db = NULL;
    }
    sqlite3_shutdown();
    (void)cairn_flush();
    return exit_code;
}

#ifndef CAIRN_HOST_TEST
CAIRN_MAIN_WITH_HEAP(16U * 1024U * 1024U)
#endif
