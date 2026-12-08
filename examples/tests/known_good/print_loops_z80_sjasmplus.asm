; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations

; ROM ($00-$3fff)
po_msg      equ $0c0a
pr_string   equ $203c

    org $8000

pydis_start:
start:
    call sub_c8019                                                    ; 8000: cd 19 80    ...
    call sub_c8023                                                    ; 8003: cd 23 80    .#.
    call sub_c802e                                                    ; 8006: cd 2e 80    ...
    call sub_c803b                                                    ; 8009: cd 3b 80    .;.
    call sub_c8046                                                    ; 800c: cd 46 80    .F.
    call sub_c805a                                                    ; 800f: cd 5a 80    .Z.
    call sub_c806c                                                    ; 8012: cd 6c 80    .l.
    call sub_c8077                                                    ; 8015: cd 77 80    .w.
    ret                                                               ; 8018: c9          .

sub_c8019:
    ld hl,$807f                                                       ; 8019: 21 7f 80    !..
    ; Print "Hello"
loop_c801c:
    ld a,(hl)                                                         ; 801c: 7e          ~
    and a                                                             ; 801d: a7          .
    ret z                                                             ; 801e: c8          .
    rst $10                                                           ; 801f: d7          .   ; Print a character
    inc hl                                                            ; 8020: 23          #
    jr loop_c801c                                                     ; 8021: 18 f9       ..

sub_c8023:
    ld hl,$8085                                                       ; 8023: 21 85 80    !..
    ld b,5                                                            ; 8026: 06 05       ..
    ; Print "World"
loop_c8028:
    ld a,(hl)                                                         ; 8028: 7e          ~
    rst $10                                                           ; 8029: d7          .   ; Print a character
    inc hl                                                            ; 802a: 23          #
    djnz loop_c8028                                                   ; 802b: 10 fb       ..
    ret                                                               ; 802d: c9          .

sub_c802e:
    ld hl,$808a                                                       ; 802e: 21 8a 80    !..
    ; Print "Done"
loop_c8031:
    ld a,(hl)                                                         ; 8031: 7e          ~
    and $7f                                                           ; 8032: e6 7f       ..
    rst $10                                                           ; 8034: d7          .   ; Print a character
    bit 7,(hl)                                                        ; 8035: cb 7e       .~
    inc hl                                                            ; 8037: 23          #
    jr z,loop_c8031                                                   ; 8038: 28 f7       (.
    ret                                                               ; 803a: c9          .

sub_c803b:
    ld hl,$808e                                                       ; 803b: 21 8e 80    !..
    ; Print AT 10,5;"Score"
loop_c803e:
    ld a,(hl)                                                         ; 803e: 7e          ~
    cp $ff                                                            ; 803f: fe ff       ..
    ret z                                                             ; 8041: c8          .
    rst $10                                                           ; 8042: d7          .   ; Print a character
    inc hl                                                            ; 8043: 23          #
    jr loop_c803e                                                     ; 8044: 18 f8       ..

sub_c8046:
    ld hl,$8097                                                       ; 8046: 21 97 80    !..
    ; Print "Lives"
    call print_string                                                 ; 8049: cd 53 80    .S.
    ld hl,$809d                                                       ; 804c: 21 9d 80    !..
    ; Print "Time"
    call print_string                                                 ; 804f: cd 53 80    .S.
    ret                                                               ; 8052: c9          .

print_string:
    ; On Entry:
    ;     HL is an input
    ; Print the string at HL, up to a 0
    ld a,(hl)                                                         ; 8053: 7e          ~
    and a                                                             ; 8054: a7          .
    ret z                                                             ; 8055: c8          .
    rst $10                                                           ; 8056: d7          .   ; Print a character
    inc hl                                                            ; 8057: 23          #
    jr print_string                                                   ; 8058: 18 f9       ..

sub_c805a:
    ld de,$80a2                                                       ; 805a: 11 a2 80    ...
    ld bc,3                                                           ; 805d: 01 03 00    ...
    call pr_string                                                    ; 8060: cd 3c 20    .<  ; Print "Hi!"
    ld de,$80a5                                                       ; 8063: 11 a5 80    ...
    ld a,1                                                            ; 8066: 3e 01       >.
    call po_msg                                                       ; 8068: cd 0a 0c    ... ; Print "two"
    ret                                                               ; 806b: c9          .

sub_c806c:
    ; On Entry:
    ;     IX is an input
    ld b,4                                                            ; 806c: 06 04       ..
loop_c806e:
    ld a,(ix+0)                                                       ; 806e: dd 7e 00    .~.
    rst $10                                                           ; 8071: d7          .   ; Print a character
    inc ix                                                            ; 8072: dd 23       .#
    djnz loop_c806e                                                   ; 8074: 10 f8       ..
    ret                                                               ; 8076: c9          .

sub_c8077:
    ld b,$0a                                                          ; 8077: 06 0a       ..
    ; Print 10 spaces
loop_c8079:
    ld a,$20                                                          ; 8079: 3e 20       >
    rst $10                                                           ; 807b: d7          .   ; Print ' '
    djnz loop_c8079                                                   ; 807c: 10 fb       ..
    ret                                                               ; 807e: c9          .

hello:
world equ hello+6
done equ hello+11
score equ hello+15
lives equ hello+24
time equ hello+30
hi equ hello+35
messages equ hello+38
    db $48, $65, $6c, $6c, $6f,   0, $57, $6f, $72, $6c, $64, $44     ; 807f: 48 65 6c... Hel
    db $6f, $6e, $e5, $16, $0a,   5, $53, $63, $6f, $72, $65, $ff     ; 808b: 6f 6e e5... on.
    db $4c, $69, $76, $65, $73,   0, $54, $69, $6d, $65,   0, $48     ; 8097: 4c 69 76... Liv
    db $69, $21, $80, $6f, $6e, $e5, $74, $77, $ef                    ; 80a3: 69 21 80... i!.
pydis_end:


; Automatically generated labels:
;     loop_c801c
;     loop_c8028
;     loop_c8031
;     loop_c803e
;     loop_c806e
;     loop_c8079
;     sub_c8019
;     sub_c8023
;     sub_c802e
;     sub_c803b
;     sub_c8046
;     sub_c805a
;     sub_c806c
;     sub_c8077

; Stats:
;
;     Total size (Code + Data) = 172 bytes
;     Code                     = 127 bytes (74%)
;     Data                     = 45 bytes (26%)
;
;     Number of instructions   = 67
;     Number of data bytes     = 45 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

