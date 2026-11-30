; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
l9000   equ $9000

    org $8000

pydis_start:
start:
    call sub_c8010                                                    ; 8000: cd 10 80    ...
    call sub_c802f                                                    ; 8003: cd 2f 80    ./.
    call sub_c8052                                                    ; 8006: cd 52 80    .R.
    call sub_c806c                                                    ; 8009: cd 6c 80    .l.
    call c8086                                                        ; 800c: cd 86 80    ...
    ret                                                               ; 800f: c9          .

sub_c8010:
    ld a,(l9000)                                                      ; 8010: 3a 00 90    :..
    and 3                                                             ; 8013: e6 03       ..
    ld e,a                                                            ; 8015: 5f          _
    ld d,0                                                            ; 8016: 16 00       ..
    ld hl,l801f                                                       ; 8018: 21 1f 80    !..
    add hl,de                                                         ; 801b: 19          .
    ld e,(hl)                                                         ; 801c: 5e          ^
    add hl,de                                                         ; 801d: 19          .
    jp (hl)                                                           ; 801e: e9          .

; A jump table of 4 offsets (for the JP (HL) at $801e), each the offset from itself to where it points
l801f:
    db sub_c8023 - $                                                  ; 801f: 04          .
    db sub_c8026 - $                                                  ; 8020: 06          .
    db sub_c8029 - $                                                  ; 8021: 08          .
    db sub_c802c - $                                                  ; 8022: 0a          .

sub_c8023:
    ld a,1                                                            ; 8023: 3e 01       >.
    ret                                                               ; 8025: c9          .

sub_c8026:
    ld a,2                                                            ; 8026: 3e 02       >.
    ret                                                               ; 8028: c9          .

sub_c8029:
    ld a,3                                                            ; 8029: 3e 03       >.
    ret                                                               ; 802b: c9          .

sub_c802c:
    ld a,4                                                            ; 802c: 3e 04       >.
    ret                                                               ; 802e: c9          .

sub_c802f:
    ld a,(l9000)                                                      ; 802f: 3a 00 90    :..
    cp 5                                                              ; 8032: fe 05       ..
    ret c                                                             ; 8034: d8          .
    cp 8                                                              ; 8035: fe 08       ..
    ret nc                                                            ; 8037: d0          .
    ld c,a                                                            ; 8038: 4f          O
    ld b,0                                                            ; 8039: 06 00       ..
    ld hl,$8041                                                       ; 803b: 21 41 80    !A.
    add hl,bc                                                         ; 803e: 09          .
    ld c,(hl)                                                         ; 803f: 4e          N
    add hl,bc                                                         ; 8040: 09          .
    push hl                                                           ; 8041: e5          .
    ld hl,(l9000)                                                     ; 8042: 2a 00 90    *..
    ret                                                               ; 8045: c9          .

; A jump table of 3 offsets (for the RET at $8045), each the offset from itself to where it points
    db sub_c8049 - $                                                  ; 8046: 03          .
    db sub_c804c - $                                                  ; 8047: 05          .
    db sub_c804f - $                                                  ; 8048: 07          .

sub_c8049:
    ld b,5                                                            ; 8049: 06 05       ..
    ret                                                               ; 804b: c9          .

sub_c804c:
    ld b,6                                                            ; 804c: 06 06       ..
    ret                                                               ; 804e: c9          .

sub_c804f:
    ld b,7                                                            ; 804f: 06 07       ..
    ret                                                               ; 8051: c9          .

sub_c8052:
    ld a,(l9000)                                                      ; 8052: 3a 00 90    :..
    and 1                                                             ; 8055: e6 01       ..
    ld e,a                                                            ; 8057: 5f          _
    ld d,0                                                            ; 8058: 16 00       ..
    ld hl,l8064                                                       ; 805a: 21 64 80    !d.
    add hl,de                                                         ; 805d: 19          .
    ld e,(hl)                                                         ; 805e: 5e          ^
    add hl,de                                                         ; 805f: 19          .
    push hl                                                           ; 8060: e5          .
    jp c8086                                                          ; 8061: c3 86 80    ...

; A jump table of 2 offsets (for the JP at $8061), each the offset from itself to where it points
l8064:
    db sub_c8066 - $                                                  ; 8064: 02          .
    db sub_c8069 - $                                                  ; 8065: 04          .

sub_c8066:
    ld c,8                                                            ; 8066: 0e 08       ..
    ret                                                               ; 8068: c9          .

sub_c8069:
    ld c,9                                                            ; 8069: 0e 09       ..
    ret                                                               ; 806b: c9          .

sub_c806c:
    ld a,(l9000)                                                      ; 806c: 3a 00 90    :..
    cp 3                                                              ; 806f: fe 03       ..
    ret nc                                                            ; 8071: d0          .
    ld e,a                                                            ; 8072: 5f          _
    ld d,0                                                            ; 8073: 16 00       ..
    ld hl,l807d                                                       ; 8075: 21 7d 80    !}.
    add hl,de                                                         ; 8078: 19          .
    ld e,(hl)                                                         ; 8079: 5e          ^
    add hl,de                                                         ; 807a: 19          .
    ld a,(hl)                                                         ; 807b: 7e          ~
    ret                                                               ; 807c: c9          .

; A table of 3 offsets (for the LD at $807b), each the offset from itself to where it points
l807d:
    db l8080 - $                                                      ; 807d: 03          .
    db l8081 - $                                                      ; 807e: 03          .
    db l8083 - $                                                      ; 807f: 04          .
l8080:
    db $0a                                                            ; 8080: 0a          .
l8081:
    db $14, $15                                                       ; 8081: 14 15       ..
l8083:
    db $1e, $1f, $20                                                  ; 8083: 1e 1f 20    ..

c8086:
    ld a,(l9000)                                                      ; 8086: 3a 00 90    :..
    ret                                                               ; 8089: c9          .

pydis_end:

    assert (l801f) == $801f
    assert (l8064) == $8064
    assert (l807d) == $807d

; Automatically generated labels:
;     c8086
;     l801f
;     l8064
;     l807d
;     l8080
;     l8081
;     l8083
;     l9000
;     sub_c8010
;     sub_c8023
;     sub_c8026
;     sub_c8029
;     sub_c802c
;     sub_c802f
;     sub_c8049
;     sub_c804c
;     sub_c804f
;     sub_c8052
;     sub_c8066
;     sub_c8069
;     sub_c806c

; Stats:
;
;     Total size (Code + Data) = 138 bytes
;     Code                     = 120 bytes (87%)
;     Data                     = 18 bytes (13%)
;
;     Number of instructions   = 70
;     Number of data bytes     = 18 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

