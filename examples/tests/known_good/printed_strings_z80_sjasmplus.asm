; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations

; ROM ($00-$3fff)
po_msg      equ $0c0a
pr_string   equ $203c

    org $8000

pydis_start:
start:
    ld hl,$8053                                                       ; 8000: 21 53 80    !S.
    ; Print "Hello\n"
    call print_string                                                 ; 8003: cd 22 80    .".
    call sub_c8029                                                    ; 8006: cd 29 80    .).
    call sub_c8036                                                    ; 8009: cd 36 80    .6.
    call sub_c8048                                                    ; 800c: cd 48 80    .H.
    ld hl,$8073                                                       ; 800f: 21 73 80    !s.
    ; Print "Goodbye"
    call print_string                                                 ; 8012: cd 22 80    .".
    ld hl,$8077                                                       ; 8015: 21 77 80    !w.
    ; Print "bye"
    call print_string                                                 ; 8018: cd 22 80    .".
    ld hl,$807b                                                       ; 801b: 21 7b 80    !{.
    ; Print "Line one\nLine two\n"
    call print_string                                                 ; 801e: cd 22 80    .".
    ret                                                               ; 8021: c9          .

print_string:
    ; On Entry:
    ;     HL is an input
    ; Print the string at HL, up to a 0
    ld a,(hl)                                                         ; 8022: 7e          ~
    and a                                                             ; 8023: a7          .
    ret z                                                             ; 8024: c8          .
    rst $10                                                           ; 8025: d7          .   ; Print a character
    inc hl                                                            ; 8026: 23          #
    jr print_string                                                   ; 8027: 18 f9       ..

sub_c8029:
    ld hl,$805a                                                       ; 8029: 21 5a 80    !Z.
    ; Print "Done"
loop_c802c:
    ld a,(hl)                                                         ; 802c: 7e          ~
    and $7f                                                           ; 802d: e6 7f       ..
    rst $10                                                           ; 802f: d7          .   ; Print a character
    bit 7,(hl)                                                        ; 8030: cb 7e       .~
    inc hl                                                            ; 8032: 23          #
    jr z,loop_c802c                                                   ; 8033: 28 f7       (.
    ret                                                               ; 8035: c9          .

sub_c8036:
    ld de,$805e                                                       ; 8036: 11 5e 80    .^.
    ld bc,5                                                           ; 8039: 01 05 00    ...
    call pr_string                                                    ; 803c: cd 3c 20    .<  ; Print "World"
    ld de,$8063                                                       ; 803f: 11 63 80    .c.
    ld a,1                                                            ; 8042: 3e 01       >.
    call po_msg                                                       ; 8044: cd 0a 0c    ... ; Print "two"
    ret                                                               ; 8047: c9          .

sub_c8048:
    ld hl,$806a                                                       ; 8048: 21 6a 80    !j.
    ; Print AT 10,5;"Score"
loop_c804b:
    ld a,(hl)                                                         ; 804b: 7e          ~
    cp $ff                                                            ; 804c: fe ff       ..
    ret z                                                             ; 804e: c8          .
    rst $10                                                           ; 804f: d7          .   ; Print a character
    inc hl                                                            ; 8050: 23          #
    jr loop_c804b                                                     ; 8051: 18 f8       ..

    db "Hello", $0d, 0                                                ; 8053: 48 65 6c... Hel
    db "Don", $80 + 'e'                                               ; 805a: 44 6f 6e... Don
    db "World"                                                        ; 805e: 57 6f 72... Wor
    db $80, $6f, $6e, $e5                                             ; 8063: 80 6f 6e... .on
    db "tw", $80 + 'o'                                                ; 8067: 74 77 ef    tw.
    db $16, $0a, 5                                                    ; 806a: 16 0a 05    ...
    db "Score"                                                        ; 806d: 53 63 6f... Sco
    db $ff                                                            ; 8072: ff          .
    db "Good"                                                         ; 8073: 47 6f 6f... Goo
bye:
    db "bye", 0                                                       ; 8077: 62 79 65... bye
    db "Line one", $0d                                                ; 807b: 4c 69 6e... Lin
    db "Line two", $0d, 0                                             ; 8084: 4c 69 6e... Lin
pydis_end:

    assert ($80 + 'e') == $e5
    assert ($80 + 'o') == $ef

; Automatically generated labels:
;     loop_c802c
;     loop_c804b
;     sub_c8029
;     sub_c8036
;     sub_c8048

; Stats:
;
;     Total size (Code + Data) = 142 bytes
;     Code                     = 83 bytes (58%)
;     Data                     = 59 bytes (42%)
;
;     Number of instructions   = 40
;     Number of data bytes     = 8 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 51 bytes
;     Number of strings        = 9

