use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::completion::STONE_SUBCOMMANDS;
use super::*;

fn test_ctx() -> CompletionContext {
    CompletionContext {
        aliases: vec!["init".into(), "blk0".into(), "ping0".into(), "@0".into()],
        initrd_bins: vec![
            "ping.elf".into(),
            "pong.elf".into(),
            "fault-probe.elf".into(),
            "virtio-blk.elf".into(),
        ],
        store_objects: vec!["httpd.conf".into(), "notes.md".into(), "httpd.log".into()],
        store_tags: vec!["#config".into(), "app=httpd".into(), "#notes".into()],
        store_snaps: vec!["baseline".into(), "pre-upgrade".into()],
        ..CompletionContext::default()
    }
}

fn feed(ed: &mut LineEditor, bytes: &[u8], ctx: &CompletionContext) -> (Vec<EditEvent>, String) {
    let mut events = Vec::new();
    let mut out = String::new();
    for &b in bytes {
        let ev = ed.handle_byte(b, ctx, &mut out);
        if ev != EditEvent::Continue {
            events.push(ev);
        }
    }
    (events, out)
}

#[test]
fn autosuggestion_predicts_and_accepts_via_right_and_ctrl_f() {
    let ctx = test_ctx();
    let mut ed = LineEditor::new();

    // Built-in template prediction for "sp".
    let (_, out) = feed(&mut ed, b"sp", &ctx);
    assert_eq!(
        ed.suggest("sp").as_deref(),
        Some("awn ping.elf --tier user --quota 4M")
    );
    assert!(out.contains("\x1b[90mawn ping.elf --tier user --quota 4M\x1b[0m"));

    // Right arrow at EOL accepts full suggestion.
    feed(&mut ed, b"\x1b[C", &ctx);
    assert_eq!(ed.buffer(), "spawn ping.elf --tier user --quota 4M");

    // Submit it, then push a different spawn into history and verify history wins.
    let (evs, _) = feed(&mut ed, b"\r", &ctx);
    assert_eq!(
        evs,
        vec![EditEvent::Submit(
            "spawn ping.elf --tier user --quota 4M".into()
        )]
    );
    ed.push_history("spawn pong.elf --tier untrusted");

    feed(&mut ed, b"sp", &ctx);
    assert_eq!(
        ed.suggest("sp").as_deref(),
        Some("awn pong.elf --tier untrusted")
    );

    // Ctrl+F accepts full autosuggestion immediately.
    feed(&mut ed, &[0x06], &ctx);
    assert_eq!(ed.buffer(), "spawn pong.elf --tier untrusted");
}

#[test]
fn tab_completion_unique_ambiguous_and_contextual() {
    let ctx = test_ctx();
    let mut ed = LineEditor::new();

    // Unique command prefix: "sys" -> "sysinfo ".
    feed(&mut ed, b"sys\t", &ctx);
    assert_eq!(ed.buffer(), "sysinfo ");

    // Clear and test contextual spawn completion: "spawn p\t" -> common prefix "p" + list ping.elf/pong.elf.
    feed(&mut ed, &[0x15], &ctx); // Ctrl+U
    let (_, out) = feed(&mut ed, b"spawn p\t", &ctx);
    assert_eq!(ed.buffer(), "spawn p");
    assert!(out.contains("ping.elf"));
    assert!(out.contains("pong.elf"));

    // Narrow to unique match: "i\t" -> "spawn ping.elf ".
    feed(&mut ed, b"i\t", &ctx);
    assert_eq!(ed.buffer(), "spawn ping.elf ");

    // Flag value completion: "--tier un\t" -> "untrusted ".
    feed(&mut ed, b"--tier un\t", &ctx);
    assert_eq!(ed.buffer(), "spawn ping.elf --tier untrusted ");

    // Domain alias completion for caps: "caps bl\t" -> "caps blk0 ".
    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"caps bl\t", &ctx);
    assert_eq!(ed.buffer(), "caps blk0 ");

    // blk subcommand completion: "blk i\t" -> "blk info ".
    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"blk i\t", &ctx);
    assert_eq!(ed.buffer(), "blk info ");

    // sv subcommand completion: "sv \t" -> lists manifest/status; "sv s\t" -> "sv status ".
    feed(&mut ed, &[0x15], &ctx);
    let (_, out) = feed(&mut ed, b"sv \t", &ctx);
    assert_eq!(ed.buffer(), "sv ");
    assert!(out.contains("status"));
    assert!(out.contains("manifest"));
    feed(&mut ed, b"s\t", &ctx);
    assert_eq!(ed.buffer(), "sv status ");
    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"sv m\t", &ctx);
    assert_eq!(ed.buffer(), "sv manifest ");

    // ls path completion: "ls /bo\t" -> extends common prefix "/boot" + lists /boot, /boot/limine.
    feed(&mut ed, &[0x15], &ctx);
    let (_, out) = feed(&mut ed, b"ls /bo\t", &ctx);
    assert_eq!(ed.buffer(), "ls /boot");
    assert!(out.contains("/boot/limine"));
}

#[test]
fn editing_keys_and_cursor_movement() {
    let ctx = test_ctx();
    let mut ed = LineEditor::new();

    feed(&mut ed, b"hello world", &ctx);
    assert_eq!(ed.buffer(), "hello world");
    assert_eq!(ed.cursor(), 11);

    // Ctrl+A (Home) + insert "say "
    feed(&mut ed, &[0x01], &ctx);
    assert_eq!(ed.cursor(), 0);
    feed(&mut ed, b"say ", &ctx);
    assert_eq!(ed.buffer(), "say hello world");

    // Ctrl+E (End) + Ctrl+W (kill prev word "world")
    feed(&mut ed, &[0x05, 0x17], &ctx);
    assert_eq!(ed.buffer(), "say hello ");

    // Left arrow x2 + Delete (ESC [ 3 ~) + Backspace
    feed(&mut ed, b"\x1b[D\x1b[D", &ctx);
    assert_eq!(ed.cursor(), 8);
    feed(&mut ed, b"\x1b[3~", &ctx); // deletes 'o'
    assert_eq!(ed.buffer(), "say hell ");
    feed(&mut ed, &[0x7f], &ctx); // backspace deletes second 'l'
    assert_eq!(ed.buffer(), "say hel ");

    // Ctrl+K kills to EOL
    feed(&mut ed, &[0x0b], &ctx);
    assert_eq!(ed.buffer(), "say hel");

    // Ctrl+U kills to BOL
    feed(&mut ed, &[0x15], &ctx);
    assert_eq!(ed.buffer(), "");

    // Ctrl+D on empty line returns Eof
    let (evs, _) = feed(&mut ed, &[0x04], &ctx);
    assert_eq!(evs, vec![EditEvent::Eof]);
}

#[test]
fn history_navigation_and_ctrl_r_reverse_search() {
    let ctx = test_ctx();
    let mut ed = LineEditor::new();

    ed.push_history("ps");
    ed.push_history("ps"); // consecutive dup ignored
    ed.push_history("lspci");
    ed.push_history("caps init");
    assert_eq!(ed.history().len(), 3);

    // Draft preserved across Up/Down
    feed(&mut ed, b"draft", &ctx);
    feed(&mut ed, b"\x1b[A", &ctx);
    assert_eq!(ed.buffer(), "caps init");
    feed(&mut ed, b"\x1b[A", &ctx);
    assert_eq!(ed.buffer(), "lspci");
    feed(&mut ed, b"\x1b[B", &ctx);
    assert_eq!(ed.buffer(), "caps init");
    feed(&mut ed, b"\x1b[B", &ctx);
    assert_eq!(ed.buffer(), "draft");

    // Ctrl+R reverse search + Esc cancels and restores draft
    let (_, out) = feed(&mut ed, b"\x12lsp", &ctx);
    assert!(ed.is_searching());
    assert!(out.contains("(reverse-i-search)"));
    assert!(out.contains("lspci"));
    feed(&mut ed, &[0x1b], &ctx);
    assert!(!ed.is_searching());
    assert_eq!(ed.buffer(), "draft");

    // Ctrl+R reverse search + Enter accepts and submits match
    let (evs, _) = feed(&mut ed, b"\x12caps\r", &ctx);
    assert!(!ed.is_searching());
    assert_eq!(evs, vec![EditEvent::Submit("caps init".into())]);
}

#[test]
fn ctrl_c_ctrl_l_ss3_home_end_and_history_cap() {
    let ctx = test_ctx();
    let mut ed = LineEditor::new();

    feed(&mut ed, b"abc", &ctx);
    // SS3 Home (ESC O H) and End (ESC O F)
    feed(&mut ed, b"\x1bOH", &ctx);
    assert_eq!(ed.cursor(), 0);
    feed(&mut ed, b"\x1bOF", &ctx);
    assert_eq!(ed.cursor(), 3);

    // Ctrl+L emits clear-screen + redraws prompt
    let (_, out) = feed(&mut ed, &[0x0c], &ctx);
    assert!(out.contains("\x1b[2J\x1b[H"));
    assert!(out.contains("abc"));

    // Ctrl+C cancels line and resets buffer
    let (evs, out) = feed(&mut ed, &[0x03], &ctx);
    assert_eq!(evs, vec![EditEvent::Cancel]);
    assert!(out.contains("^C"));
    assert_eq!(ed.buffer(), "");

    // History caps at MAX_HISTORY (64), dropping oldest entries
    for i in 0..(MAX_HISTORY + 10) {
        ed.push_history(&alloc::format!("cmd{i}"));
    }
    assert_eq!(ed.history().len(), MAX_HISTORY);
    assert_eq!(ed.history()[0], "cmd10");
    assert_eq!(ed.history()[MAX_HISTORY - 1], "cmd73");
}

#[test]
fn scope_prompt_width_rendering_and_store_tab_completion() {
    let ctx = test_ctx();
    let mut ed = LineEditor::new();

    // Unscoped prompt: "cairn ▸ " (width 8).
    assert_eq!(ed.prompt_visible_width(), 8);
    let mut p = String::new();
    ed.render_prompt(&mut p);
    assert_eq!(p, PROMPT);

    // Scoped prompt: "cairn [#config app=httpd] ▸ " (width 11 + 17 = 28).
    ed.set_scope_label("#config app=httpd");
    assert_eq!(ed.scope_label(), "#config app=httpd");
    assert_eq!(ed.prompt_visible_width(), 11 + "#config app=httpd".len());
    p.clear();
    ed.render_prompt(&mut p);
    assert!(p.contains("\x1b[36m[#config app=httpd] "));
    assert!(p.contains("▸ "));

    // Cursor math with scoped prompt stays exact.
    feed(&mut ed, b"ls", &ctx);
    assert_eq!(ed.cursor_column(), ed.prompt_visible_width() + 2);
    feed(&mut ed, b"\x1b[D", &ctx);
    assert_eq!(ed.cursor_column(), ed.prompt_visible_width() + 1);

    // Clearing scope restores base prompt.
    ed.set_scope_label("");
    assert_eq!(ed.prompt_visible_width(), 8);

    // Tab completion for live store objects: cat / tag / seal / rm / append.
    feed(&mut ed, &[0x05, 0x15], &ctx);
    let (_, out) = feed(&mut ed, b"cat htt\t", &ctx);
    assert_eq!(ed.buffer(), "cat httpd.");
    assert!(out.contains("httpd.conf"));
    assert!(out.contains("httpd.log"));
    feed(&mut ed, b"c\t", &ctx);
    assert_eq!(ed.buffer(), "cat httpd.conf ");

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"seal not\t", &ctx);
    assert_eq!(ed.buffer(), "seal notes.md ");

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"rm not\t", &ctx);
    assert_eq!(ed.buffer(), "rm notes.md ");

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"append httpd.l\t", &ctx);
    assert_eq!(ed.buffer(), "append httpd.log ");

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"tag not\t", &ctx);
    assert_eq!(ed.buffer(), "tag notes.md ");

    // Tab completion for ls/use tags and /ext4 path.
    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"ls #co\t", &ctx);
    assert_eq!(ed.buffer(), "ls #config ");

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"use app=\t", &ctx);
    assert_eq!(ed.buffer(), "use app=httpd ");

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"ls /ex\t", &ctx);
    assert_eq!(ed.buffer(), "ls /ext4 ");

    // Tab completion for live snapshots & snap subcommands.
    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"rollback ba\t", &ctx);
    assert_eq!(ed.buffer(), "rollback baseline ");

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"snap c\t", &ctx);
    assert_eq!(ed.buffer(), "snap create ");

    // Built-in autosuggestion templates for storage verbs.
    assert_eq!(ed.suggest("roll").as_deref(), Some("back "));
    assert_eq!(ed.suggest("ls /e").as_deref(), Some("xt4"));

    // Tab completion for `describe <tab>` completes domain aliases.
    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"describe bl\t", &ctx);
    assert_eq!(ed.buffer(), "describe blk0 ");

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"describe in\t", &ctx);
    assert_eq!(ed.buffer(), "describe init ");

    // Built-in autosuggestion templates for networking & describe commands.
    assert_eq!(ed.suggest("ne").as_deref(), Some("t"));
    assert_eq!(ed.suggest("pi").as_deref(), Some("ng 10.0.2.2"));
    assert_eq!(ed.suggest("ht").as_deref(), Some("tp 10.0.2.2:80 /"));
    assert_eq!(ed.suggest("des").as_deref(), Some("cribe blk0"));
}

#[test]
fn tab_completion_and_suggestions_for_dmesg_logs_and_initrd_programs() {
    let mut ctx = test_ctx();
    ctx.initrd_bins.push("smp-probe.elf".into());
    ctx.initrd_bins.push("broker-svc".into());
    ctx.initrd_bins.push("blk-svc.elf".into());
    ctx.initrd_bins.push("tty-svc.elf".into());

    let mut ed = LineEditor::new();
    assert_eq!(ed.suggest("dm").as_deref(), Some("esg"));
    assert_eq!(ed.suggest("lo").as_deref(), Some("gs kmsg 20"));

    feed(&mut ed, b"dme\t", &ctx);
    assert_eq!(ed.buffer(), "dmesg ");

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"log\t", &ctx);
    assert_eq!(ed.buffer(), "logs ");
    feed(&mut ed, b"k\t", &ctx);
    assert_eq!(ed.buffer(), "logs kmsg ");

    // Standalone initrd binary basenames Tab-complete in command position and highlight green.
    feed(&mut ed, &[0x15], &ctx);
    let (_, out) = feed(&mut ed, b"smp\t", &ctx);
    assert_eq!(ed.buffer(), "smp-probe ");
    assert!(out.contains("\x1b[1;32msmp-probe\x1b[0m"));

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"tty\t", &ctx);
    assert_eq!(ed.buffer(), "tty-svc ");

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"faul\t", &ctx);
    assert_eq!(ed.buffer(), "fault-probe ");

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"blk-\t", &ctx);
    assert_eq!(ed.buffer(), "blk-svc ");

    feed(&mut ed, &[0x15], &ctx);
    let (_, out) = feed(&mut ed, b"brok\t", &ctx);
    assert_eq!(ed.buffer(), "broker-svc ");
    assert!(out.contains("\x1b[1;32mbroker-svc\x1b[0m"));
}

#[test]
fn sak_ctrl_right_bracket_emits_edit_event_sak_and_admin_prompt_renders() {
    let ctx = test_ctx();
    let mut ed = LineEditor::new();

    // Normal editing mode: 0x1D emits EditEvent::Sak and clears active line cleanly.
    feed(&mut ed, b"partial", &ctx);
    let (evs, _) = feed(&mut ed, &[SAK_BYTE], &ctx);
    assert_eq!(evs, vec![EditEvent::Sak]);
    assert_eq!(ed.buffer(), "");
    assert_eq!(ed.cursor(), 0);

    // Reverse search mode: 0x1D exits search immediately and emits EditEvent::Sak.
    ed.push_history("sysinfo");
    feed(&mut ed, b"\x12sys", &ctx);
    assert!(ed.is_searching());
    let (evs, _) = feed(&mut ed, &[0x1D], &ctx);
    assert_eq!(evs, vec![EditEvent::Sak]);
    assert!(!ed.is_searching());
    assert_eq!(ed.buffer(), "");

    // Admin mode prompt rendering and exact visible width / cursor column math.
    assert!(!ed.is_admin_mode());
    ed.set_admin_mode(true);
    assert!(ed.is_admin_mode());
    assert_eq!(ed.prompt_visible_width(), 16); // "cairn [admin] ▸ "

    let mut p = String::new();
    ed.render_prompt(&mut p);
    assert!(p.contains("\x1b[1;31mcairn "));
    assert!(p.contains("\x1b[33m[admin] "));
    assert!(p.contains("▸ "));

    feed(&mut ed, b"back", &ctx);
    assert_eq!(ed.cursor_column(), 20);

    // Admin mode combined with active working scope.
    ed.set_scope_label("#ops");
    assert_eq!(ed.prompt_visible_width(), 16 + 3 + 4); // "cairn [admin] [#ops] ▸ "
    p.clear();
    ed.render_prompt(&mut p);
    assert!(p.contains("[admin] "));
    assert!(p.contains("[#ops] "));
    assert_eq!(ed.cursor_column(), 23 + 4);
}

#[test]
fn tab_completion_for_aliases_env_vars_ext4_stone_and_job_control() {
    let mut ctx = test_ctx();
    ctx.shell_aliases = vec!["ll".into(), "fasttop".into()];
    ctx.env_vars = vec!["TABSTOP".into(), "TERM".into(), "HOME".into()];
    ctx.ext4_paths = vec![
        "/ext4/logs/".into(),
        "/ext4/logs/boot.txt".into(),
        "/ext4/readme.md".into(),
    ];
    ctx.job_ids = vec!["%1".into(), "%2".into()];

    let mut ed = LineEditor::new();

    // New built-in commands (`jobs`, `fg`, `kill`, `stone`, `https`).
    feed(&mut ed, b"jo\t", &ctx);
    assert_eq!(ed.buffer(), "jobs ");

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"ki\t", &ctx);
    assert_eq!(ed.buffer(), "kill ");

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"st\t", &ctx);
    assert_eq!(ed.buffer(), "stone ");

    // User-defined shell aliases complete in command position and highlight green.
    feed(&mut ed, &[0x15], &ctx);
    let (_, out) = feed(&mut ed, b"fastt\t", &ctx);
    assert_eq!(ed.buffer(), "fasttop ");
    assert!(out.contains("\x1b[1;32mfasttop\x1b[0m"));

    // `$VAR` completion (unique & ambiguous + inline `KEY=$VAR`).
    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"echo $HO\t", &ctx);
    assert_eq!(ed.buffer(), "echo $HOME ");

    feed(&mut ed, &[0x15], &ctx);
    let (_, out) = feed(&mut ed, b"echo $T\t", &ctx);
    assert_eq!(ed.buffer(), "echo $T");
    assert!(out.contains("$TABSTOP"));
    assert!(out.contains("$TERM"));

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"TAB=$TA\t", &ctx);
    assert_eq!(ed.buffer(), "TAB=$TABSTOP ");

    // `/ext4/...` completion (directories keep trailing `/` without space; files append space).
    feed(&mut ed, &[0x15], &ctx);
    let (_, out) = feed(&mut ed, b"ls /ext4/\t", &ctx);
    assert!(out.contains("/ext4/logs/"));
    assert!(out.contains("/ext4/readme.md"));

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"cat /ext4/logs/bo\t", &ctx);
    assert_eq!(ed.buffer(), "cat /ext4/logs/boot.txt ");

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"rm /ext4/rea\t", &ctx);
    assert_eq!(ed.buffer(), "rm /ext4/readme.md ");

    // `stone` subcommand completion.
    feed(&mut ed, &[0x15], &ctx);
    let (_, out) = feed(&mut ed, b"stone \t", &ctx);
    for sub in STONE_SUBCOMMANDS {
        assert!(out.contains(sub), "stone completion missing '{sub}'");
    }

    feed(&mut ed, &[0x15], &ctx);
    let (_, out) = feed(&mut ed, b"stone key\t", &ctx);
    assert_eq!(ed.buffer(), "stone key");
    assert!(out.contains("keygen"));
    assert!(out.contains("keys"));

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"stone ro\t", &ctx);
    assert_eq!(ed.buffer(), "stone rollback ");

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"stone sn\t", &ctx);
    assert_eq!(ed.buffer(), "stone snapshots ");

    // `fg` / `kill` job ID completion + `date --sync` + `https --insecure`.
    feed(&mut ed, &[0x15], &ctx);
    let (_, out) = feed(&mut ed, b"fg %\t", &ctx);
    assert!(out.contains("%1"));
    assert!(out.contains("%2"));

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"date --s\t", &ctx);
    assert_eq!(ed.buffer(), "date --sync ");

    feed(&mut ed, &[0x15], &ctx);
    feed(&mut ed, b"https --in\t", &ctx);
    assert_eq!(ed.buffer(), "https --insecure ");
}
