; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
l9000   equ $9000

    org $8000

pydis_start:
start:
    call sub_c800d                                                    ; 8000: cd 0d 80    ...
    call sub_c8033                                                    ; 8003: cd 33 80    .3.
    call sub_c8052                                                    ; 8006: cd 52 80    .R.
    call sub_c8068                                                    ; 8009: cd 68 80    .h.
    ret                                                               ; 800c: c9          .

; $800d referenced 1 time by $8000
sub_c800d:
    ld a,(l9000)                                                      ; 800d: 3a 00 90    :..
    and 3                                                             ; 8010: e6 03       ..
    add a,a                                                           ; 8012: 87          .
    ld e,a                                                            ; 8013: 5f          _
    ld d,0                                                            ; 8014: 16 00       ..
    ld hl,jumps                                                       ; 8016: 21 1f 80    !..
    add hl,de                                                         ; 8019: 19          .
    ld a,(hl)                                                         ; 801a: 7e          ~
    inc hl                                                            ; 801b: 23          #
    ld h,(hl)                                                         ; 801c: 66          f
    ld l,a                                                            ; 801d: 6f          o
    jp (hl)                                                           ; 801e: e9          .

jumps:
    dw sub_c8027                                                      ; 801f: 27 80       '.
    dw sub_c802a                                                      ; 8021: 2a 80       *.
    dw sub_c802d                                                      ; 8023: 2d 80       -.
    dw sub_c8030                                                      ; 8025: 30 80       0.

sub_c8027:
    ld b,1                                                            ; 8027: 06 01       ..
    ret                                                               ; 8029: c9          .

sub_c802a:
    ld b,2                                                            ; 802a: 06 02       ..
    ret                                                               ; 802c: c9          .

sub_c802d:
    ld b,3                                                            ; 802d: 06 03       ..
    ret                                                               ; 802f: c9          .

sub_c8030:
    ld b,4                                                            ; 8030: 06 04       ..
    ret                                                               ; 8032: c9          .

; $8033 referenced 1 time by $8003
sub_c8033:
    ld a,(l9000)                                                      ; 8033: 3a 00 90    :..
    cp 2                                                              ; 8036: fe 02       ..
    ret c                                                             ; 8038: d8          .
    cp 5                                                              ; 8039: fe 05       ..
    ret nc                                                            ; 803b: d0          .
    ld e,a                                                            ; 803c: 5f          _
    ld d,0                                                            ; 803d: 16 00       ..
    ld hl,l8046 - 2                                                   ; 803f: 21 44 80    !D.
    add hl,de                                                         ; 8042: 19          .
    ld e,(hl)                                                         ; 8043: 5e          ^
    add hl,de                                                         ; 8044: 19          .
    jp (hl)                                                           ; 8045: e9          .

l8046:
    db sub_c8049 - $                                                  ; 8046: 03          .
    db sub_c804c - $                                                  ; 8047: 05          .
    db sub_c804f - $                                                  ; 8048: 07          .

sub_c8049:
    ld c,5                                                            ; 8049: 0e 05       ..
    ret                                                               ; 804b: c9          .

sub_c804c:
    ld c,6                                                            ; 804c: 0e 06       ..
    ret                                                               ; 804e: c9          .

sub_c804f:
    ld c,7                                                            ; 804f: 0e 07       ..
    ret                                                               ; 8051: c9          .

; $8052 referenced 1 time by $8006
sub_c8052:
    ld a,(l9000)                                                      ; 8052: 3a 00 90    :..
    and 7                                                             ; 8055: e6 07       ..
    ld c,a                                                            ; 8057: 4f          O
    ld b,0                                                            ; 8058: 06 00       ..
    ld hl,masks                                                       ; 805a: 21 60 80    !`.
    add hl,bc                                                         ; 805d: 09          .
    ld a,(hl)                                                         ; 805e: 7e          ~
    ret                                                               ; 805f: c9          .

masks:
    db 1, 2, 4, 8, $10, $20, $40, $80                                 ; 8060: 01 02 04... ...

; $8068 referenced 1 time by $8009
sub_c8068:
    ld a,(l9000)                                                      ; 8068: 3a 00 90    :..
    cp 1                                                              ; 806b: fe 01       ..
    ret c                                                             ; 806d: d8          .
    cp 4                                                              ; 806e: fe 04       ..
    ret nc                                                            ; 8070: d0          .
    ld c,a                                                            ; 8071: 4f          O
    ld b,0                                                            ; 8072: 06 00       ..
    ld hl,l807a - 1                                                   ; 8074: 21 79 80    !y.
    add hl,bc                                                         ; 8077: 09          .
    ld a,(hl)                                                         ; 8078: 7e          ~
    ret                                                               ; 8079: c9          .

; A table of 3 bytes, indexed by BC (1 to 3), read at $8078
l807a:
    db $0a, $14, $1e                                                  ; 807a: 0a 14 1e    ...
pydis_end:

    assert (jumps) == $801f
    assert (l8046 - 2) == $8044
    assert (l807a - 1) == $8079
    assert (masks) == $8060
    assert (sub_c8027) == $8027
    assert (sub_c802a) == $802a
    assert (sub_c802d) == $802d
    assert (sub_c8030) == $8030

; Label references by decreasing frequency:
;     l9000:       4
;     sub_c800d:   1
;     sub_c8033:   1
;     sub_c8052:   1
;     sub_c8068:   1

; Automatically generated labels:
;     l8046
;     l807a
;     l9000
;     sub_c800d
;     sub_c8027
;     sub_c802a
;     sub_c802d
;     sub_c8030
;     sub_c8033
;     sub_c8049
;     sub_c804c
;     sub_c804f
;     sub_c8052
;     sub_c8068

; Stats:
;
;     Total size (Code + Data) = 125 bytes
;     Code                     = 103 bytes (82%)
;     Data                     = 22 bytes (18%)
;
;     Number of instructions   = 62
;     Number of data bytes     = 14 bytes
;     Number of data words     = 8 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

