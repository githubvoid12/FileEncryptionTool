"""Builds Final_Report.pdf and Contribution_Table.pdf for the FET project.

Usage (from any folder):
    python build_report.py [--evidence DIR] [--source DIR] [--out DIR]
                           [--full-code]
Screenshots found in the Evidence folder are embedded; missing ones
show a labelled empty frame so the layout stays the same.
"""
import argparse
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.lib.utils import ImageReader
from reportlab.graphics.shapes import Drawing, Line, Rect, String
from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph,
                                Preformatted, SimpleDocTemplate, Spacer,
                                Table, TableStyle)

# ---------------------------------------------------------------- settings
UNIVERSITY = "Lahore Garrison University"
DEPARTMENT = "Department of Software Engineering"
COURSE = "Introduction to Cyber Security (Lab) - BS Software Engineering, 1st Semester"
TITLE = "Secure File Encryption Tool"
SUBTITLE = "Topic 3: File Encryption Tool"
GROUP_NAME = "GROUP C"   # fill in before final build
SECTION = "A"                      # fill in before final build
INSTRUCTOR = "JAWERIA RAMAZAN"   # fill in before final build
DATE = "December 2026"
REPO = "https://github.com/githubvoid12/FileEncryptionTool"

MEMBERS = [  # name, roll, role, responsibility
    ("Umar Abdurhman", "024", "Project Lead (Group Leader)",
     "Planning and deadlines, GCR submission, final check of all files, "
     "coordination of the group."),
    ("Muhammad Qasim", "030", "Implementation Lead",
     "Architecture and interface contract; main code (crypto_core, "
     "key_manager, hash_tools, logger, ui, main); GitHub repository."),
    ("Umar Arif", "022", "Security Analyst",
     "Threats, vulnerabilities, controls, before and after comparison, "
     "security recommendations."),
    ("Taha Irfan", "028", "Tester and Evidence Manager",
     "Test table, pytest suite review, screenshots, Evidence folder, "
     "cross-platform testing."),
    ("Ali Rehman", "017", "Documentation Lead",
     "Report writing and formatting, README files, references."),
]

EVID_PREFIX = "Evidence/"
FONT, FONT_B, FONT_I, MONO = ("Times-Roman", "Times-Bold", "Times-Italic",
                              "Courier")

# ---------------------------------------------------------------- styles
body = ParagraphStyle("body", fontName=FONT, fontSize=11, leading=12.65,
                      alignment=TA_JUSTIFY, spaceAfter=5)
h1 = ParagraphStyle("h1", fontName=FONT_B, fontSize=14, leading=17,
                    spaceBefore=10, spaceAfter=6)
h2 = ParagraphStyle("h2", fontName=FONT_B, fontSize=12, leading=14.5,
                    spaceBefore=7, spaceAfter=4)
bullet = ParagraphStyle("bullet", parent=body, leftIndent=16,
                        bulletIndent=5, spaceAfter=2)
cell = ParagraphStyle("cell", fontName=FONT, fontSize=9, leading=10.4)
cellb = ParagraphStyle("cellb", parent=cell, fontName=FONT_B)
cap = ParagraphStyle("cap", fontName=FONT_I, fontSize=9.5, leading=11,
                     alignment=TA_CENTER, spaceBefore=2, spaceAfter=7)
center = ParagraphStyle("center", parent=body, alignment=TA_CENTER)
code = ParagraphStyle("code", fontName=MONO, fontSize=5.8, leading=6.6)

counters = {"fig": 0, "tab": 0}


def P(text, style=body):
    return Paragraph(text, style)


def H1(text):
    return Paragraph(text, h1)


def H2(text):
    return Paragraph(text, h2)


def bullets(items):
    return [Paragraph(t, bullet, bulletText="\u2022") for t in items]


def table_caption(text):
    counters["tab"] += 1
    return Paragraph(f"Table {counters['tab']}: {text}", cap)


def grid(rows, widths, header=True, font=cell):
    """Table of wrapped paragraphs with light grid and shaded header."""
    data = []
    for r_i, row in enumerate(rows):
        st = cellb if (header and r_i == 0) else font
        data.append([c if not isinstance(c, str) else Paragraph(c, st)
                     for c in row])
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
             ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("TOPPADDING", (0, 0), (-1, -1), 3),
             ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0),
                      colors.HexColor("#D9E2F3")))
    t.setStyle(TableStyle(style))
    return t


# ---------------------------------------------------------------- figures
def fig_cell(evidence, name, caption, width, max_h):
    """Return a list [image-or-frame, caption] for one figure."""
    counters["fig"] += 1
    label = f"Figure {counters['fig']}: {caption}"
    path = evidence / f"{name}.png"
    if path.is_file():
        iw, ih = ImageReader(str(path)).getSize()
        scale = min(width / iw, max_h / ih)
        pic = Image(str(path), width=iw * scale, height=ih * scale)
    else:
        pic = Table([[Paragraph(
            f"<i>Screenshot not found:<br/>{EVID_PREFIX}{name}.png</i>",
            cell)]], colWidths=[width], rowHeights=[max_h * 0.9])
        pic.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6,
                                  colors.grey),
                                 ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
    return [pic, Paragraph(label, cap)]


def fig_grid(evidence, items, cols=2, width=8.1 * cm, max_h=5.2 * cm):
    """Lay screenshots out in a table, `cols` per row."""
    out, row = [], []
    for name, caption in items:
        row.append(fig_cell(evidence, name, caption, width, max_h))
        if len(row) == cols:
            out.append(row)
            row = []
    if row:
        row += [""] * (cols - len(row))
        out.append(row)
    flow = []
    for r in out:
        t = Table([r], colWidths=[(width + 0.4 * cm)] * cols)
        t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("ALIGN", (0, 0), (-1, -1), "CENTER")]))
        flow.append(KeepTogether(t))
    return flow


def architecture_drawing():
    """Module diagram drawn with simple shapes."""
    d = Drawing(15.5 * cm, 7.2 * cm)

    def box(x, y, w, h, text, fill):
        d.add(Rect(x, y, w, h, fillColor=colors.HexColor(fill),
                   strokeColor=colors.black, strokeWidth=0.8))
        d.add(String(x + w / 2, y + h / 2 - 3, text, textAnchor="middle",
                     fontName=FONT_B, fontSize=9))

    def arrow(x1, y1, x2, y2):
        d.add(Line(x1, y1, x2, y2, strokeColor=colors.black,
                   strokeWidth=0.8))

    box(5.7 * cm, 6.0 * cm, 4.0 * cm, 0.9 * cm, "main.py (menu loop)",
        "#FFE699")
    box(0.2 * cm, 4.2 * cm, 3.4 * cm, 0.9 * cm, "ui.py (rich, questionary)",
        "#C5E0B4")
    box(11.6 * cm, 4.2 * cm, 3.4 * cm, 0.9 * cm, "logger.py", "#C5E0B4")
    box(0.2 * cm, 2.0 * cm, 3.4 * cm, 0.9 * cm, "key_manager.py", "#BDD7EE")
    box(5.9 * cm, 2.0 * cm, 3.6 * cm, 0.9 * cm, "hash_tools.py", "#BDD7EE")
    box(11.6 * cm, 2.0 * cm, 3.4 * cm, 0.9 * cm, "crypto_core.py",
        "#F4B183")
    d.add(String(7.75 * cm, 0.5 * cm, "Arrows point from caller to module "
                 "used. All modules also use crypto_core exceptions.",
                 textAnchor="middle", fontName=FONT_I, fontSize=8))
    arrow(5.7 * cm, 6.4 * cm, 1.9 * cm, 5.1 * cm)    # main -> ui
    arrow(9.7 * cm, 6.4 * cm, 13.3 * cm, 5.1 * cm)   # main -> logger
    arrow(6.5 * cm, 6.0 * cm, 1.9 * cm, 2.9 * cm)    # main -> key_manager
    arrow(7.7 * cm, 6.0 * cm, 7.7 * cm, 2.9 * cm)    # main -> hash_tools
    arrow(9.0 * cm, 6.0 * cm, 12.8 * cm, 2.9 * cm)   # main -> crypto_core
    arrow(3.6 * cm, 2.45 * cm, 5.9 * cm, 2.45 * cm)  # key_manager <-> ht
    arrow(9.5 * cm, 2.45 * cm, 11.6 * cm, 2.45 * cm)  # ht -> crypto_core
    return d


# ---------------------------------------------------------------- page deco
def footer(canvas, doc):
    canvas.saveState()
    canvas.setFont(FONT, 9)
    canvas.drawCentredString(A4[0] / 2, 1.1 * cm, f"{TITLE}  -  Page "
                             f"{doc.page}")
    canvas.restoreState()


# ---------------------------------------------------------------- report
def build_report(out_dir, evidence, source, full_code):
    s = []
    # ---- 1. Title page
    s += [Spacer(1, 2.2 * cm),
          P(f"<b>{UNIVERSITY}</b>", ParagraphStyle(
              "t1", parent=center, fontSize=20, leading=24)),
          P(DEPARTMENT, ParagraphStyle("t2", parent=center, fontSize=14,
                                       leading=18)),
          P(COURSE, center), Spacer(1, 2 * cm),
          P("<b>LAB PROJECT REPORT</b>", ParagraphStyle(
              "t3", parent=center, fontSize=14, leading=18)),
          P(f"<b>{TITLE}</b>", ParagraphStyle(
              "t4", parent=center, fontSize=26, leading=32)),
          P(SUBTITLE, ParagraphStyle("t5", parent=center, fontSize=13,
                                     leading=17)),
          Spacer(1, 1.6 * cm)]
    rows = [["Name", "Roll No.", "Role"]]
    for n, r, role, _ in MEMBERS:
        rows.append([n, r, role])
    s.append(grid(rows, [6 * cm, 2.5 * cm, 6.5 * cm]))
    s += [Spacer(1, 0.8 * cm),
          P(f"<b>Group name:</b> {GROUP_NAME} &nbsp;&nbsp; "
            f"<b>Section:</b> {SECTION}", center),
          P(f"<b>Instructor:</b> {INSTRUCTOR}", center),
          P(f"<b>Date:</b> {DATE}", center),
          P(f"<b>Source code:</b> {REPO}", center), PageBreak()]

    # ---- 2. Introduction
    s += [H1("1. Introduction"),
          H2("1.1 Problem and scenario"),
          P("Files that hold private information, such as notes, "
            "assignments, contracts or backups, are often stored or "
            "shared in plain form. A lost laptop, a shared USB drive, a "
            "cloud backup or a curious user with file access is enough to "
            "expose them. Encryption turns a readable file into "
            "unreadable data that only a person with the right secret can "
            "restore. This project builds a small command-line tool that "
            "protects files with modern, authenticated encryption and "
            "shows, step by step, how symmetric and asymmetric "
            "cryptography work together."),
          H2("1.2 Assets"),
          ] + bullets([
              "<b>Confidential files</b> (documents, notes, data) that the "
              "user wants to protect.",
              "<b>Passwords and passphrases</b> that unlock the files and "
              "private keys.",
              "<b>RSA private keys</b>, which can unlock every file "
              "encrypted for that key owner.",
              "<b>File integrity</b>: the assurance that a decrypted file "
              "is exactly the original.",
          ]) + [
          H2("1.3 Objectives"),
          ] + bullets([
              "Encrypt and decrypt files with AES-256-GCM using a "
              "password-derived key (Scrypt).",
              "Generate an RSA-2048 key pair and store the private key as "
              "a passphrase-encrypted PEM file.",
              "Provide hybrid encryption: a random AES key encrypts the "
              "file and the RSA public key encrypts that AES key.",
              "Verify integrity with SHA-256 and detect modified files.",
              "Explain symmetric versus asymmetric use and key handling "
              "inside the tool.",
              "Show friendly errors (never a raw traceback) and keep an "
              "activity log that contains no secrets.",
          ]) + [
          H2("1.4 Scope"),
          P("The tool is a university learning project written in "
            "Python 3.10+ that runs on Fedora, Ubuntu, Kali and Windows "
            "10/11. It uses only the <i>cryptography</i>, <i>rich</i>, "
            "<i>questionary</i> and <i>pytest</i> libraries plus the "
            "Python standard library. It uses no network access and does "
            "not call OpenSSL. All testing uses dummy data. The tool does "
            "not provide digital signatures, key servers or folder-level "
            "encryption.")]

    # ---- 3. Threats and vulnerabilities
    s += [H1("2. Threats and Vulnerabilities"),
          P("Risk is rated Low, Medium or High from the likelihood of the "
            "event and the impact on the assets, <i>before</i> the tool's "
            "controls are applied."),
          H2("2.1 Threats")]
    s.append(table_caption("Threats, risk rating and controls"))
    s.append(grid([
        ["ID", "Threat", "Asset", "Risk", "Control in this tool"],
        ["TH1", "Theft or copying of an encrypted or plain file (lost "
                "device, shared drive, backup leak).", "Files", "High",
         "AES-256-GCM encryption; output is unreadable without the key."],
        ["TH2", "Brute-force or dictionary attack on the password.",
         "Files, passwords", "High",
         "Scrypt (N=32768, r=8, p=1) slows each guess; minimum 8 "
         "characters; random salt."],
        ["TH3", "Theft or leakage of the RSA private key.",
         "Private keys", "High",
         "Private key stored as passphrase-encrypted PKCS8 PEM; mode 0600 "
         "(best effort); key guide screen."],
        ["TH4", "Tampering with an encrypted file (bit flips, truncation, "
                "swapped header).", "Integrity", "Medium",
         "GCM tag and authenticated header; output written only after "
         "the tag verifies."],
        ["TH5", "Ciphertext analysis or reuse (identical files giving "
                "identical output, replay of known ciphertext).",
         "Files", "Medium",
         "Fresh random salt, AES key and nonce for every encryption."],
        ["TH6", "Using the wrong key or the wrong decrypt mode, leading "
                "to confusion or data loss.", "Files, keys", "Low",
         "Header mode byte; clear error panels for wrong key and wrong "
         "mode."],
    ], [1.1 * cm, 5.2 * cm, 2.2 * cm, 1.3 * cm, 6.2 * cm]))
    s += [H2("2.2 Vulnerabilities"),
          P("The following weaknesses are typical in file-encryption "
            "software. The right column shows how this project avoids "
            "each one.")]
    s.append(table_caption("Vulnerabilities, risk rating and mitigation"))
    s.append(grid([
        ["ID", "Vulnerability", "Risk", "Mitigation in this tool"],
        ["V1", "Weak or very short passwords.", "High",
         "Minimum length 8 for new passwords and passphrases; guide "
         "recommends 12 or more."],
        ["V2", "Hard-coded or unprotected keys.", "High",
         "No keys in code; keys derived from a password or loaded from "
         "encrypted PEM files; keys/ folder is git-ignored."],
        ["V3", "No integrity check (unauthenticated modes such as ECB or "
               "plain CBC).", "High",
         "AES-GCM authenticated encryption; SHA-256 check after "
         "decryption."],
        ["V4", "Reused salt or nonce.", "High",
         "os.urandom salt (16 B) and nonce (12 B) generated on every "
         "encryption; tested by T-10."],
        ["V5", "Private key file readable by other users.", "Medium",
         "Passphrase-encrypted PEM plus chmod 0600 where supported. "
         "Limitation: a short window with default permissions."],
        ["V6", "Plaintext or partial output left on disk after a failed "
               "decryption.", "Medium",
         "Output is written to a .part file, renamed only after "
         "verification, and deleted on any failure."],
        ["V7", "Secrets written to logs or shown in errors.", "Medium",
         "Log lines hold file names and exception class names only; "
         "passwords are read with hidden input."],
    ], [1.1 * cm, 5.4 * cm, 1.4 * cm, 8.1 * cm]))

    # ---- 4. Design and tools
    s += [H1("3. Design and Tools"),
          H2("3.1 Approach"),
          P("The program is split into small modules with one job each, "
            "so a student can read and explain every file. A frozen "
            "<i>interface contract</i> fixed all function names, "
            "parameters, exceptions, constants and file formats before "
            "coding started, so the modules fit together without "
            "changes."),
          H2("3.2 Architecture")]
    s.append(architecture_drawing())
    counters["fig"] += 1
    s.append(P(f"Figure {counters['fig']}: Module architecture", cap))
    s.append(table_caption("Modules and responsibilities"))
    s.append(grid([
        ["File", "Responsibility"],
        ["main.py", "Entry point, menu loop, one handler per menu option, "
                    "catches every error."],
        ["ui.py", "All screen output and prompts (rich panels, tables, "
                  "progress bar, questionary menu, file browser)."],
        ["crypto_core.py", "AES-256-GCM streaming, Scrypt, RSA-2048, "
                           "hybrid functions and all custom exceptions."],
        ["hash_tools.py", "SHA-256 of a file and hash verification."],
        ["key_manager.py", "Generate, save, load and list RSA key files."],
        ["logger.py", "Activity log without secrets."],
        ["tests/test_crypto.py", "pytest suite for T-01 to T-10 plus two "
                                 "extra tests."],
    ], [3.6 * cm, 12.4 * cm]))
    s += [H2("3.3 Tools and versions"),
          P("Python 3.10 or newer (tested with 3.13.5 on Windows); "
            "<i>cryptography</i> 42 or newer for AES-GCM, Scrypt and RSA; "
            "<i>rich</i> 13.7 or newer for the console interface; "
            "<i>questionary</i> 2.0.1 or newer for menus and prompts; "
            "<i>pytest</i> 8 or newer for the automated tests. "
            "Development was done on Fedora with Git and GitHub; tests "
            "were repeated on Ubuntu and Windows 10/11."),
          H2("3.4 Symmetric and asymmetric encryption")]
    s.append(table_caption("Symmetric (AES) versus asymmetric (RSA)"))
    s.append(grid([
        ["Property", "Symmetric (AES-256-GCM)", "Asymmetric (RSA-2048)"],
        ["Keys", "One shared secret key",
         "Public key encrypts, private key decrypts"],
        ["Speed", "Very fast, good for large files",
         "Slow, only for small data"],
        ["Main problem", "Sharing the key safely",
         "Slow and size limited"],
        ["Used here for", "File contents (both modes)",
         "Wrapping the random AES key (OAEP)"],
        ["Key protection", "Derived from password with Scrypt",
         "Private key saved as passphrase-encrypted PEM"],
    ], [3.0 * cm, 6.0 * cm, 7.0 * cm]))
    s += [Spacer(1, 4),
          P("<b>Hybrid mode</b> combines both: a random 256-bit AES key "
            "encrypts the file quickly, and the receiver's RSA public key "
            "encrypts only that small AES key. Only the matching private "
            "key can recover it."),
          H2("3.5 Key handling")]
    s += bullets([
        "Password mode: the password is never stored; Scrypt turns it "
        "and a random 16-byte salt into a 32-byte AES key.",
        "Hybrid mode: the AES key is random, used once, and stored only "
        "in wrapped (RSA-encrypted) form inside the file header.",
        "The RSA private key is written as an encrypted PEM; its "
        "passphrase is asked each time it is loaded.",
        "Keys live in the git-ignored keys/ folder, apart from "
        "encrypted files in output/.",
    ])

    # ---- 5. Implementation
    s += [H1("4. Implementation"),
          H2("4.1 Encrypted file formats"),
          P("Every encrypted file starts with a 6-byte prefix: MAGIC "
            "\"FET1\" (4 bytes), VERSION 0x01 (1 byte) and MODE (1 byte: "
            "0x01 password, 0x02 hybrid). The program checks size, magic, "
            "version and mode in that order and rejects unknown files "
            "with a clear message.")]
    s.append(table_caption("Password mode layout (minimum 50 bytes)"))
    s.append(grid([
        ["Offset", "Length", "Field"],
        ["[0:4]", "4 B", "MAGIC (FET1)"],
        ["[4:5] / [5:6]", "1 B each", "VERSION 0x01 / MODE 0x01"],
        ["[6:22]", "16 B", "Scrypt salt"],
        ["[22:34]", "12 B", "AES-GCM nonce"],
        ["[34:-16]", "variable", "Ciphertext"],
        ["[-16:]", "16 B", "GCM authentication tag (header [0:22] is "
                            "authenticated as AAD)"],
    ], [3.2 * cm, 2.6 * cm, 10.2 * cm]))
    s.append(Spacer(1, 4))
    s.append(table_caption("Hybrid mode layout (minimum 290 bytes)"))
    s.append(grid([
        ["Offset", "Length", "Field"],
        ["[0:4]", "4 B", "MAGIC (FET1)"],
        ["[4:5] / [5:6]", "1 B each", "VERSION 0x01 / MODE 0x02"],
        ["[6:262]", "256 B", "AES key wrapped with RSA-OAEP "
                             "(MGF1-SHA-256, SHA-256)"],
        ["[262:274]", "12 B", "AES-GCM nonce"],
        ["[274:-16]", "variable", "Ciphertext"],
        ["[-16:]", "16 B", "GCM authentication tag (header [0:262] is "
                            "authenticated as AAD)"],
    ], [3.2 * cm, 2.6 * cm, 10.2 * cm]))
    s += [H2("4.2 Main design decisions")]
    s += bullets([
        "<b>Streaming GCM</b> in 1 MiB chunks keeps memory use constant "
        "and allows a progress bar for large files.",
        "<b>Header authentication:</b> all header bytes before the nonce "
        "are passed to GCM as additional authenticated data, so changing "
        "the header is detected.",
        "<b>Safe output:</b> results are written to a <i>.part</i> file "
        "and renamed only on success; existing files are never "
        "overwritten.",
        "<b>Error mapping:</b> library errors are converted to project "
        "exceptions such as WrongPasswordOrTamperedError, WrongKeyError "
        "and TamperedFileError, which the interface shows as friendly "
        "panels.",
        "<b>Password mode</b> cannot tell a wrong password from a "
        "modified file because GCM reports the same failure; hybrid mode "
        "can, because the key unwrap and the tag check fail separately.",
        "<b>Logging:</b> each event is one line with time, action, "
        "status and a short detail (file names only).",
    ])
    s += [H2("4.3 User interface"),
          P("The console interface shows a gradient start-up animation, a "
            "banner, a 10-item menu (number keys select instantly), a "
            "file browser, hidden password prompts with hints, a progress "
            "bar, and coloured result panels (green success, red error, "
            "blue information). The comparison table, key handling guide "
            "and activity log are separate screens."),
          H2("4.4 Development method and AI assistance"),
          P("The code was drafted with AI coding assistants (Google AI "
            "Studio and Claude) under strict prompts. Each file was "
            "reviewed against the frozen interface contract, fixed where "
            "it deviated, then tested with pytest and manual runs. The "
            "group has read and can explain the code. This use of tools "
            "is declared in the references.")]

    # ---- 6. Testing
    ev = evidence
    s += [H1("5. Testing and Results"),
          P("The ten required tests (T-01 to T-10) were automated in "
            "tests/test_crypto.py and also run by hand through the "
            "interface. Two extra tests check bad magic bytes and mode "
            "mismatch. All 12 tests passed on Fedora, Ubuntu and "
            "Windows.")]
    s.append(table_caption("Test table (expected versus actual)"))
    s.append(grid([
        ["No.", "Test description", "Expected result", "Actual result",
         "Pass / Fail"],
        ["T-01", "Encrypt a text file with a password",
         ".enc created, starts with FET1, text unreadable",
         "As expected", "Pass"],
        ["T-02", "Decrypt with the correct password",
         "Original restored, SHA-256 matches", "As expected", "Pass"],
        ["T-03", "Decrypt with a wrong password",
         "Rejected, friendly error, no output file", "As expected",
         "Pass"],
        ["T-04", "Flip one byte in the .enc file",
         "GCM rejects it, no output or .part file", "As expected",
         "Pass"],
        ["T-05", "Generate RSA key pair",
         "Two PEM files; private key encrypted", "As expected", "Pass"],
        ["T-06", "Hybrid encrypt then decrypt",
         "File restored correctly", "As expected", "Pass"],
        ["T-07", "Hybrid decrypt with wrong private key",
         "Rejected (Wrong key), no output", "As expected", "Pass"],
        ["T-08", "Encrypt a missing file",
         "Error panel, no crash", "As expected", "Pass"],
        ["T-09", "Encrypt a 50 MB file",
         "Works, progress bar shown, hashes match", "As expected",
         "Pass"],
        ["T-10", "Encrypt the same file twice",
         "Different ciphertext (random salt/nonce)", "As expected",
         "Pass"],
        ["X-01", "File with bad magic bytes", "Rejected as invalid file",
         "As expected", "Pass"],
        ["X-02", "Password file given to hybrid decrypt (and reverse)",
         "Rejected with mode message", "As expected", "Pass"],
    ], [1.1 * cm, 4.6 * cm, 5.2 * cm, 2.9 * cm, 2.2 * cm]))
    s += [Spacer(1, 6), H2("5.1 Evidence: password mode and integrity")]
    s += fig_grid(ev, [
        ("Test01_encrypt_ok", "T-01 encryption complete"),
        ("Test02_decrypt_ok", "T-02 decryption and SHA-256 panel"),
        ("Test03_wrong_password", "T-03 wrong password rejected"),
        ("Test04_tampered_file", "T-04 tampered file rejected"),
        ("Test10_two_ciphertexts", "T-10 same file, different ciphertext"),
        ("Before_After_hash_match", "Hash of original equals decrypted"),
    ])
    s += [H2("5.2 Evidence: RSA keys and hybrid mode")]
    s += fig_grid(ev, [
        ("Test05_rsa_keygen", "T-05 key pair created"),
        ("Test05b_pem_files", "T-05 PEM headers (encrypted private key)"),
        ("Test06a_hybrid_encrypt", "T-06 hybrid encryption"),
        ("Test06_hybrid_ok", "T-06 hybrid decryption"),
        ("Test07_wrong_private_key", "T-07 wrong private key rejected"),
        ("Test08_missing_file", "T-08 missing file handled"),
    ])
    s += [H2("5.3 Evidence: large file, test suite and screens")]
    s += fig_grid(ev, [
        ("Test09_large_file_progress", "T-09 50 MB file with progress bar"),
        ("Test_pytest_all_pass", "pytest: 12 passed (Fedora)"),
        ("Menu_and_banner", "Main menu and banner"),
        ("Comparison_table", "Symmetric vs asymmetric screen"),
        ("Key_guide", "Key handling guide"),
        ("Activity_log", "Activity log (no secrets)"),
    ])
    s += [H2("5.4 Cross-platform results")]
    s.append(table_caption("Platforms tested"))
    s.append(grid([
        ["Platform", "Result", "Note"],
        ["Fedora (development)", "12 passed", "All manual tests T-01 to "
                                              "T-10 done"],
        ["Ubuntu", "12 passed", "Install, menu, encrypt, decrypt"],
        ["Windows 10/11", "12 passed", "Python 3.13.5; install, menu, "
                                       "encrypt, decrypt"],
        ["Kali Linux", "Not separately tested",
         "Same Debian-family Linux steps as Ubuntu"],
    ], [4.2 * cm, 4.0 * cm, 7.8 * cm]))
    s.append(Spacer(1, 5))
    s += fig_grid(ev, [
        ("Windows_pytest", "Windows: pytest result"),
        ("Windows_menu", "Windows: main menu"),
        ("Windows_file_browser", "Windows: file browser"),
        ("Windows_encrypt_decrypt", "Windows: encryption"),
        ("Windows_decrypt_hash", "Windows: decryption and hash"),
        ("Windows_wrong_password", "Windows: wrong password"),
        ("Ubuntu_pytest", "Ubuntu: pytest result"),
        ("Ubuntu_menu", "Ubuntu: main menu"),
        ("Ubuntu_file_browser", "Ubuntu: file browser"),
        ("Ubuntu_encrypt_decrypt", "Ubuntu: encryption"),
        ("Ubuntu_decrypt_hash", "Ubuntu: decryption and hash"),
    ])
    s += [H2("5.5 Before and after"),
          P("<b>Before:</b> a plain text file can be opened by anyone who "
            "obtains it, and a changed file looks normal. <b>After:</b> "
            "the encrypted file begins with the FET1 header followed by "
            "random-looking bytes (Figure for T-01 and T-10); the same "
            "file encrypted twice gives different output; a wrong "
            "password, wrong key or modified byte is rejected and leaves "
            "no output; and the SHA-256 of the decrypted file equals the "
            "original (Before and After figure).")]

    # ---- 7. Recommendations
    s += [H1("6. Security Recommendations")]
    s += bullets([
        "Use a long, unique password or passphrase (12 or more "
        "characters, ideally a phrase) and never reuse it.",
        "Never share your private key or its passphrase; share only the "
        "public key.",
        "Keep keys in a different place from the encrypted files and "
        "keep an offline backup of the private key.",
        "Remember that a lost password or private key cannot be "
        "recovered; test a decryption before deleting the original.",
        "Verify the SHA-256 hash after decryption, especially when a "
        "file travels over email or USB.",
        "Never hard-code keys or passwords in scripts or commit them to "
        "Git; keep keys/ and output/ in .gitignore.",
        "Keep Python and libraries updated so security fixes in the "
        "cryptography library are applied.",
    ])

    # ---- 8. Conclusion
    s += [H1("7. Conclusion"),
          P("The project delivers a working, cross-platform command-line "
            "tool that encrypts and decrypts files with AES-256-GCM, "
            "creates RSA-2048 key pairs, supports hybrid encryption, "
            "checks integrity with SHA-256, explains symmetric versus "
            "asymmetric cryptography and key handling, and reports "
            "problems through friendly panels. All ten required tests and "
            "two extra tests pass on three operating systems."),
          H2("7.1 Limitations")]
    s += bullets([
        "In password mode a wrong password and a modified file give the "
        "same error because AES-GCM cannot tell them apart.",
        "Hybrid mode does not prove who encrypted a file because no "
        "digital signatures are used.",
        "A new private key file briefly has default permissions before "
        "it is restricted to 0600; this has no effect on Windows.",
        "Python cannot guarantee that secrets are wiped from memory.",
        "Kali Linux was not tested separately, and the tool has not been "
        "security audited.",
    ])
    s += [H2("7.2 Future improvements")]
    s += bullets([
        "Digital signatures (for example RSA-PSS or Ed25519) to prove "
        "the sender.",
        "A memory-hard KDF such as Argon2 and user-selectable Scrypt "
        "strength.",
        "Folder encryption, secure deletion of originals and key "
        "rotation.",
        "A graphical front end and a CI pipeline that runs the tests on "
        "all platforms.",
    ])

    # ---- 9. References
    s += [H1("8. References"),
          ]
    refs = [
        "Python Cryptographic Authority, \"cryptography documentation,\" "
        "[Online]. Available: https://cryptography.io",
        "Textualize, \"Rich: Python library for rich text in the "
        "terminal,\" [Online]. Available: https://rich.readthedocs.io",
        "tmbo, \"questionary documentation,\" [Online]. Available: "
        "https://questionary.readthedocs.io",
        "pytest-dev, \"pytest documentation,\" [Online]. Available: "
        "https://docs.pytest.org",
        "M. Dworkin, \"Recommendation for Block Cipher Modes of "
        "Operation: Galois/Counter Mode (GCM) and GMAC,\" NIST SP "
        "800-38D, 2007.",
        "NIST, \"Advanced Encryption Standard (AES),\" FIPS 197, 2001.",
        "NIST, \"Secure Hash Standard (SHS),\" FIPS 180-4, 2015.",
        "C. Percival and S. Josefsson, \"The scrypt Password-Based Key "
        "Derivation Function,\" RFC 7914, 2016.",
        "K. Moriarty et al., \"PKCS #1: RSA Cryptography Specifications "
        "Version 2.2,\" RFC 8017, 2016.",
        "Python Software Foundation, \"Python 3 documentation,\" "
        "[Online]. Available: https://docs.python.org/3/",
        "Google, \"Google AI Studio,\" and Anthropic, \"Claude,\" AI "
        "assistants used to draft code and documentation, reviewed and "
        "tested by the group.",
        "Lahore Garrison University, \"Lab Project: Design, Implement "
        "and Secure,\" course handout, 2026.",
    ]
    for i, r in enumerate(refs, 1):
        s.append(Paragraph(f"[{i}] {r}", ParagraphStyle(
            "ref", parent=body, leftIndent=22, firstLineIndent=-22,
            spaceAfter=2)))

    # ---- Appendix
    s += [PageBreak(), H1("Appendix A: Code Reference"),
          P("The complete source code is in the <i>Source/</i> folder of "
            "the submission ZIP and in the repository " + REPO + ".")]
    s.append(table_caption("Public interface summary"))
    s.append(grid([
        ["Module", "Main public names"],
        ["crypto_core", "derive_key, generate_rsa_key_pair, "
                        "encrypt_file_password, decrypt_file_password, "
                        "encrypt_file_hybrid, decrypt_file_hybrid; 11 "
                        "exception classes; constants (MAGIC, "
                        "SCRYPT_N/R/P, CHUNK_SIZE, ...)"],
        ["hash_tools", "sha256_file, verify_hash"],
        ["key_manager", "generate_and_save_key_pair, save_private_key, "
                        "save_public_key, load_private_key, "
                        "load_public_key, list_private_keys, "
                        "list_public_keys"],
        ["logger", "log_event, read_recent_events"],
        ["ui", "show_*, prompt_* functions, progress_bar, "
               "show_startup_animation, prompt_browse_file"],
        ["main", "handle_* functions (one per menu item), main"],
    ], [3.0 * cm, 13.0 * cm]))
    if full_code:
        for f in ["logger.py", "hash_tools.py", "crypto_core.py",
                  "key_manager.py", "ui.py", "main.py",
                  "tests/test_crypto.py"]:
            p = source / f
            s += [PageBreak(), H2(f"Source: {f}")]
            if p.is_file():
                s.append(Preformatted(p.read_text(encoding="utf-8"), code))
            else:
                s.append(P(f"<i>{f} not found in {source}</i>"))
    s += [Spacer(1, 8), H2("Appendix B: Role Contribution Table")]
    s.append(contribution_flow(compact=True))

    doc = SimpleDocTemplate(str(out_dir / "Final_Report.pdf"),
                            pagesize=A4, leftMargin=2.5 * cm,
                            rightMargin=2.5 * cm, topMargin=2.2 * cm,
                            bottomMargin=2.2 * cm, title=TITLE,
                            author="Group: " + GROUP_NAME)
    doc.build(s, onFirstPage=footer, onLaterPages=footer)


# ---------------------------------------------------------------- contribution
def contribution_flow(compact=False):
    rows = [["#", "Name", "Roll No.", "Role", "Main responsibility"]]
    for i, (n, r, role, resp) in enumerate(MEMBERS, 1):
        rows.append([str(i), n, r, role, resp])
    return grid(rows, [0.8 * cm, 3.2 * cm, 1.6 * cm, 3.6 * cm, 6.8 * cm])


def build_contribution(out_dir):
    s = [Spacer(1, 1 * cm),
         P(f"<b>{UNIVERSITY}</b>", ParagraphStyle(
             "c1", parent=center, fontSize=16, leading=20)),
         P(DEPARTMENT, center), P(COURSE, center), Spacer(1, 0.6 * cm),
         P("<b>ROLE CONTRIBUTION TABLE</b>", ParagraphStyle(
             "c2", parent=center, fontSize=15, leading=19)),
         P(f"Project: {TITLE} ({SUBTITLE})", center),
         P(f"Group name: {GROUP_NAME} &nbsp;&nbsp; Section: {SECTION} "
           f"&nbsp;&nbsp; Group leader: Umar Abdurhman (024)", center),
         Spacer(1, 0.6 * cm)]
    s.append(contribution_flow())
    s += [Spacer(1, 0.7 * cm),
          P("<b>Shared responsibility.</b> Every member has read the "
            "whole project and can explain it in the viva: the file "
            "formats, AES-GCM and Scrypt, RSA key handling, hybrid "
            "encryption, SHA-256 integrity checks, the test table and "
            "the interface."),
          Spacer(1, 0.8 * cm)]
    sig = [["Name", "Signature", "Date"]]
    for n, r, _, _ in MEMBERS:
        sig.append([f"{n} ({r})", "", ""])
    t = grid(sig, [7 * cm, 5 * cm, 4 * cm])
    t._argH = [None] + [1.0 * cm] * len(MEMBERS)
    s.append(t)
    doc = SimpleDocTemplate(str(out_dir / "Contribution_Table.pdf"),
                            pagesize=A4, leftMargin=2.2 * cm,
                            rightMargin=2.2 * cm, topMargin=2 * cm,
                            bottomMargin=2 * cm,
                            title="Contribution Table")
    doc.build(s)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence", default="Evidence")
    ap.add_argument("--source", default="Source")
    ap.add_argument("--out", default=".")
    ap.add_argument("--full-code", action="store_true")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    build_report(out, Path(a.evidence), Path(a.source), a.full_code)
    build_contribution(out)
    print("Built Final_Report.pdf and Contribution_Table.pdf in", out)


if __name__ == "__main__":
    main()
