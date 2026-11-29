; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
l8000   equ $8000
l8001   equ $8001
l8002   equ $8002
lf000   equ $f000
lf003   equ $f003

    org $00

pydis_start:
    jp c0017                                                          ; 0000: c3 17 00    ...

    db 0, 0, 0, 0, 0                                                  ; 0003: 00 00 00... ...

rst_08:
    ; Uses the data after each call to it (found by following its code), and doesn't
    ; return
    jp c0080                                                          ; 0008: c3 80 00    ...

    db 0, 0, 0, 0, 0                                                  ; 000b: 00 00 00... ...

rst_10:
    ; Uses the data after each call to it (found by following its code), and returns
    ; after it
    ex (sp),hl                                                        ; 0010: e3          .
    ld c,(hl)                                                         ; 0011: 4e          N
    inc hl                                                            ; 0012: 23          #
    ex (sp),hl                                                        ; 0013: e3          .
    jp lf000                                                          ; 0014: c3 00 f0    ...

c0017:
    call sub_c0043                                                    ; 0017: cd 43 00    .C.
    db "Hello", 0                                                     ; 001a: 48 65 6c... Hel

    call sub_c0053                                                    ; 0020: cd 53 00    .S.
    db 5, "World"                                                     ; 0023: 05 57 6f... .Wo

    call sub_c0066                                                    ; 0029: cd 66 00    .f.
    db $34, $12                                                       ; 002c: 34 12       4.

    call sub_c007b                                                    ; 002e: cd 7b 00    .{.
    pop bc                                                            ; 0031: c1          .
    pop hl                                                            ; 0032: e1          .
    rst $10                                                           ; 0033: d7          .
    db "!"                                                            ; 0034: 21          !

    call sub_c0043                                                    ; 0035: cd 43 00    .C.
    db "Done", $0d, $0a, 0                                            ; 0038: 44 6f 6e... Don

    rst $08                                                           ; 003f: cf          .
    db 3                                                              ; 0040: 03          .
    db $ff, $ff                                                       ; 0041: ff ff       ..

sub_c0043:
    ; Uses the data after each call to it (found by following its code), and returns
    ; after it
    ex (sp),hl                                                        ; 0043: e3          .
loop_c0044:
    ld a,(hl)                                                         ; 0044: 7e          ~
    inc hl                                                            ; 0045: 23          #
    or a                                                              ; 0046: b7          .
    jr z,c0051                                                        ; 0047: 28 08       (.
    ld c,a                                                            ; 0049: 4f          O
    push hl                                                           ; 004a: e5          .
    call lf000                                                        ; 004b: cd 00 f0    ...
    pop hl                                                            ; 004e: e1          .
    jr loop_c0044                                                     ; 004f: 18 f3       ..

c0051:
    ex (sp),hl                                                        ; 0051: e3          .
    ret                                                               ; 0052: c9          .

sub_c0053:
    ; Uses the data after each call to it (found by following its code), and returns
    ; after it
    pop hl                                                            ; 0053: e1          .
    ld b,(hl)                                                         ; 0054: 46          F
    inc hl                                                            ; 0055: 23          #
loop_c0056:
    ld c,(hl)                                                         ; 0056: 4e          N
    inc hl                                                            ; 0057: 23          #
    push hl                                                           ; 0058: e5          .
    push bc                                                           ; 0059: c5          .
    ld a,(l8000)                                                      ; 005a: 3a 00 80    :..
    or a                                                              ; 005d: b7          .
    call nz,lf000                                                     ; 005e: c4 00 f0    ...
    pop bc                                                            ; 0061: c1          .
    pop hl                                                            ; 0062: e1          .
    djnz loop_c0056                                                   ; 0063: 10 f1       ..
    jp (hl)                                                           ; 0065: e9          .

sub_c0066:
    ; Uses the data after each call to it (found by following its code), and returns
    ; after it
    ld ix,0                                                           ; 0066: dd 21 00... .!.
    add ix,sp                                                         ; 006a: dd 39       .9
    ld l,(ix+0)                                                       ; 006c: dd 6e 00    .n.
    ld h,(ix+1)                                                       ; 006f: dd 66 01    .f.
    inc hl                                                            ; 0072: 23          #
    inc hl                                                            ; 0073: 23          #
    ld (ix+0),l                                                       ; 0074: dd 75 00    .u.
    ld (ix+1),h                                                       ; 0077: dd 74 01    .t.
    ret                                                               ; 007a: c9          .

sub_c007b:
    pop de                                                            ; 007b: d1          .
    push hl                                                           ; 007c: e5          .
    push bc                                                           ; 007d: c5          .
    push de                                                           ; 007e: d5          .
    ret                                                               ; 007f: c9          .

c0080:
    pop hl                                                            ; 0080: e1          .
    ld a,(hl)                                                         ; 0081: 7e          ~
    ld (l8001),a                                                      ; 0082: 32 01 80    2..
    ld sp,(l8002)                                                     ; 0085: ed 7b 02... .{.
    jp lf003                                                          ; 0089: c3 03 f0    ...

pydis_end:


; Automatically generated labels:
;     c0017
;     c0051
;     c0080
;     l8000
;     l8001
;     l8002
;     lf000
;     lf003
;     loop_c0044
;     loop_c0056
;     rst_08
;     rst_10
;     sub_c0043
;     sub_c0053
;     sub_c0066
;     sub_c007b

; Stats:
;
;     Total size (Code + Data) = 140 bytes
;     Code                     = 105 bytes (75%)
;     Data                     = 35 bytes (25%)
;
;     Number of instructions   = 61
;     Number of data bytes     = 15 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 20 bytes
;     Number of strings        = 4

