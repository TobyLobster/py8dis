; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
l9000   equ $9000

    org $8000

pydis_start:
start:
    call sub_c8013                                                    ; 8000: cd 13 80    ...
    call sub_c802c                                                    ; 8003: cd 2c 80    .,.
    call sub_c8050                                                    ; 8006: cd 50 80    .P.
    call sub_c805c                                                    ; 8009: cd 5c 80    .\.
    call sub_c807b                                                    ; 800c: cd 7b 80    .{.
    call sub_c808f                                                    ; 800f: cd 8f 80    ...
    ret                                                               ; 8012: c9          .

sub_c8013:
    ld a,(l9000)                                                      ; 8013: 3a 00 90    :..
    cp 3                                                              ; 8016: fe 03       ..
    ret nc                                                            ; 8018: d0          .
    add a,a                                                           ; 8019: 87          .
    ld e,a                                                            ; 801a: 5f          _
    ld d,0                                                            ; 801b: 16 00       ..
    ld hl,l8026                                                       ; 801d: 21 26 80    !&.
    add hl,de                                                         ; 8020: 19          .
    ld a,(hl)                                                         ; 8021: 7e          ~
    inc hl                                                            ; 8022: 23          #
    ld h,(hl)                                                         ; 8023: 66          f
    ld l,a                                                            ; 8024: 6f          o
    jp (hl)                                                           ; 8025: e9          .

; A jump table of 3 entries (for the JP (HL) at $8025)
l8026:
    dw sub_c80e2                                                      ; 8026: e2 80       ..
    dw sub_c80e5                                                      ; 8028: e5 80       ..
    dw sub_c80e8                                                      ; 802a: e8 80       ..

sub_c802c:
    ld a,(l9000)                                                      ; 802c: 3a 00 90    :..
    and 3                                                             ; 802f: e6 03       ..
    ld e,a                                                            ; 8031: 5f          _
    ld d,0                                                            ; 8032: 16 00       ..
    ld ix,l8048                                                       ; 8034: dd 21 48... .!H
    add ix,de                                                         ; 8038: dd 19       ..
    ld l,(ix+0)                                                       ; 803a: dd 6e 00    .n.
    ld ix,l804c                                                       ; 803d: dd 21 4c... .!L
    add ix,de                                                         ; 8041: dd 19       ..
    ld h,(ix+0)                                                       ; 8043: dd 66 00    .f.
    push hl                                                           ; 8046: e5          .
    ret                                                               ; 8047: c9          .

; The low bytes of a jump table of 4 entries (for the RET at $8047)
l8048:
    db low sub_c80eb                                                  ; 8048: eb          .
    db low sub_c80ee                                                  ; 8049: ee          .
    db low sub_c80f1                                                  ; 804a: f1          .
    db low sub_c80f4                                                  ; 804b: f4          .
; The high bytes of the jump table
l804c:
    db high sub_c80eb                                                 ; 804c: 80          .
    db high sub_c80ee                                                 ; 804d: 80          .
    db high sub_c80f1                                                 ; 804e: 80          .
    db high sub_c80f4                                                 ; 804f: 80          .

sub_c8050:
    ld a,(l9000)                                                      ; 8050: 3a 00 90    :..
    cp 2                                                              ; 8053: fe 02       ..
    ret nc                                                            ; 8055: d0          .
    push hl                                                           ; 8056: e5          .
    ld hl,l8071                                                       ; 8057: 21 71 80    !q.
    jr c8066                                                          ; 805a: 18 0a       ..

sub_c805c:
    ld a,(l9000)                                                      ; 805c: 3a 00 90    :..
    cp 3                                                              ; 805f: fe 03       ..
    ret nc                                                            ; 8061: d0          .
    push hl                                                           ; 8062: e5          .
    ld hl,l8075                                                       ; 8063: 21 75 80    !u.
c8066:
    add a,a                                                           ; 8066: 87          .
    ld c,a                                                            ; 8067: 4f          O
    ld b,0                                                            ; 8068: 06 00       ..
    add hl,bc                                                         ; 806a: 09          .
    ld a,(hl)                                                         ; 806b: 7e          ~
    inc hl                                                            ; 806c: 23          #
    ld h,(hl)                                                         ; 806d: 66          f
    ld l,a                                                            ; 806e: 6f          o
    ex (sp),hl                                                        ; 806f: e3          .
    ret                                                               ; 8070: c9          .

; A jump table of 2 entries (for the RET at $8070)
l8071:
    dw sub_c80e2                                                      ; 8071: e2 80       ..
    dw sub_c80e5                                                      ; 8073: e5 80       ..
; A jump table of 3 entries (for the RET at $8070)
l8075:
    dw sub_c80e8                                                      ; 8075: e8 80       ..
    dw sub_c80eb                                                      ; 8077: eb 80       ..
    dw sub_c80ee                                                      ; 8079: ee 80       ..

sub_c807b:
    ld a,(l9000)                                                      ; 807b: 3a 00 90    :..
    add a,a                                                           ; 807e: 87          .
    ld e,a                                                            ; 807f: 5f          _
    ld d,0                                                            ; 8080: 16 00       ..
    ld hl,$808b                                                       ; 8082: 21 8b 80    !..
    add hl,de                                                         ; 8085: 19          .
    ld e,(hl)                                                         ; 8086: 5e          ^
    inc hl                                                            ; 8087: 23          #
    ld d,(hl)                                                         ; 8088: 56          V
    ex de,hl                                                          ; 8089: eb          .
    jp (hl)                                                           ; 808a: e9          .

    db $f1, $80, $f4, $80                                             ; 808b: f1 80 f4... ...

sub_c808f:
    ld a,(l9000)                                                      ; 808f: 3a 00 90    :..
    and 7                                                             ; 8092: e6 07       ..
    ld c,a                                                            ; 8094: 4f          O
    ld b,0                                                            ; 8095: 06 00       ..
    ld hl,l80c6                                                       ; 8097: 21 c6 80    !..
    add hl,bc                                                         ; 809a: 09          .
    ld a,(hl)                                                         ; 809b: 7e          ~
    ld (l9000),a                                                      ; 809c: 32 00 90    2..
    ld a,(l9000)                                                      ; 809f: 3a 00 90    :..
    and 3                                                             ; 80a2: e6 03       ..
    add a,a                                                           ; 80a4: 87          .
    ld e,a                                                            ; 80a5: 5f          _
    ld d,0                                                            ; 80a6: 16 00       ..
    ld hl,l80ce                                                       ; 80a8: 21 ce 80    !..
    add hl,de                                                         ; 80ab: 19          .
    ld e,(hl)                                                         ; 80ac: 5e          ^
    inc hl                                                            ; 80ad: 23          #
    ld d,(hl)                                                         ; 80ae: 56          V
    ld (l9000),de                                                     ; 80af: ed 53 00... .S.
    ld a,(l9000)                                                      ; 80b3: 3a 00 90    :..
    cp 5                                                              ; 80b6: fe 05       ..
    ret nc                                                            ; 80b8: d0          .
    ld e,a                                                            ; 80b9: 5f          _
    ld d,0                                                            ; 80ba: 16 00       ..
    ld ix,l80d6                                                       ; 80bc: dd 21 d6... .!.
    add ix,de                                                         ; 80c0: dd 19       ..
    ld (ix+0),a                                                       ; 80c2: dd 77 00    .w.
    ret                                                               ; 80c5: c9          .

; A table of 8 bytes, indexed by BC (0 to 7), read at $809b
l80c6:
    db $80, $40, $20, $10, 8, 4, 2, 1                                 ; 80c6: 80 40 20... .@
; A table of 4 words, indexed by DE (0, 2, 4 or 6), the low bytes read at $80ac, and the high bytes read at $80ae
l80ce:
    dw $1234, $5678, $9abc, $def0                                     ; 80ce: 34 12 78... 4.x
; A table of 5 bytes, indexed by DE (0 to 4), written at $80c2
l80d6:
    db 0, 0, 0, 0, 0                                                  ; 80d6: 00 00 00... ...
    db "The end"                                                      ; 80db: 54 68 65... The

sub_c80e2:
    ld a,1                                                            ; 80e2: 3e 01       >.
    ret                                                               ; 80e4: c9          .

sub_c80e5:
    ld a,2                                                            ; 80e5: 3e 02       >.
    ret                                                               ; 80e7: c9          .

sub_c80e8:
    ld a,3                                                            ; 80e8: 3e 03       >.
    ret                                                               ; 80ea: c9          .

sub_c80eb:
    ld a,4                                                            ; 80eb: 3e 04       >.
    ret                                                               ; 80ed: c9          .

sub_c80ee:
    ld a,5                                                            ; 80ee: 3e 05       >.
    ret                                                               ; 80f0: c9          .

sub_c80f1:
    ld a,6                                                            ; 80f1: 3e 06       >.
    ret                                                               ; 80f3: c9          .

sub_c80f4:
    ld a,7                                                            ; 80f4: 3e 07       >.
    ret                                                               ; 80f6: c9          .

case6:
    ld a,(l9000)                                                      ; 80f7: 3a 00 90    :..
    and 3                                                             ; 80fa: e6 03       ..
    add a,a                                                           ; 80fc: 87          .
    ld e,a                                                            ; 80fd: 5f          _
    ld d,0                                                            ; 80fe: 16 00       ..
    ld hl,l810d                                                       ; 8100: 21 0d 81    !..
    add hl,de                                                         ; 8103: 19          .
    ld a,(hl)                                                         ; 8104: 7e          ~
    inc hl                                                            ; 8105: 23          #
    ld h,(hl)                                                         ; 8106: 66          f
    ld l,a                                                            ; 8107: 6f          o
    ld a,(hl)                                                         ; 8108: 7e          ~
    ld (l9000),a                                                      ; 8109: 32 00 90    2..
    ret                                                               ; 810c: c9          .

; A table of 4 pointers (for the LD at $8108)
l810d:
    dw l8115                                                          ; 810d: 15 81       ..
    dw l811a                                                          ; 810f: 1a 81       ..
    dw l811e                                                          ; 8111: 1e 81       ..
    dw l8122                                                          ; 8113: 22 81       ".
l8115:
    db "Zero"                                                         ; 8115: 5a 65 72... Zer
    db 0                                                              ; 8119: 00          .
l811a:
    db "One"                                                          ; 811a: 4f 6e 65    One
    db 0                                                              ; 811d: 00          .
l811e:
    db "Two"                                                          ; 811e: 54 77 6f    Two
    db 0                                                              ; 8121: 00          .
l8122:
    db "Three"                                                        ; 8122: 54 68 72... Thr
    db 0                                                              ; 8127: 00          .
pydis_end:

    assert (high sub_c80eb) == $80
    assert (high sub_c80ee) == $80
    assert (high sub_c80f1) == $80
    assert (high sub_c80f4) == $80
    assert (l8026) == $8026
    assert (l8048) == $8048
    assert (l804c) == $804c
    assert (l8071) == $8071
    assert (l8075) == $8075
    assert (l80c6) == $80c6
    assert (l80ce) == $80ce
    assert (l80d6) == $80d6
    assert (l810d) == $810d
    assert (l8115) == $8115
    assert (l811a) == $811a
    assert (l811e) == $811e
    assert (l8122) == $8122
    assert (low sub_c80eb) == $eb
    assert (low sub_c80ee) == $ee
    assert (low sub_c80f1) == $f1
    assert (low sub_c80f4) == $f4
    assert (sub_c80e2) == $80e2
    assert (sub_c80e5) == $80e5
    assert (sub_c80e8) == $80e8
    assert (sub_c80eb) == $80eb
    assert (sub_c80ee) == $80ee

; Automatically generated labels:
;     c8066
;     l8026
;     l8048
;     l804c
;     l8071
;     l8075
;     l80c6
;     l80ce
;     l80d6
;     l810d
;     l8115
;     l811a
;     l811e
;     l8122
;     l9000
;     sub_c8013
;     sub_c802c
;     sub_c8050
;     sub_c805c
;     sub_c807b
;     sub_c808f
;     sub_c80e2
;     sub_c80e5
;     sub_c80e8
;     sub_c80eb
;     sub_c80ee
;     sub_c80f1
;     sub_c80f4

; Stats:
;
;     Total size (Code + Data) = 296 bytes
;     Code                     = 213 bytes (72%)
;     Data                     = 83 bytes (28%)
;
;     Number of instructions   = 120
;     Number of data bytes     = 29 bytes
;     Number of data words     = 32 bytes
;     Number of string bytes   = 22 bytes
;     Number of strings        = 5

