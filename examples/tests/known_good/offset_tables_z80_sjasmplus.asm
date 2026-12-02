; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
l9000   equ $9000

    org $8000

pydis_start:
start:
    call sub_c801c                                                    ; 8000: cd 1c 80    ...
    call sub_c803b                                                    ; 8003: cd 3b 80    .;.
    call sub_c805e                                                    ; 8006: cd 5e 80    .^.
    call sub_c8078                                                    ; 8009: cd 78 80    .x.
    call sub_c8092                                                    ; 800c: cd 92 80    ...
    call sub_c80af                                                    ; 800f: cd af 80    ...
    call sub_c80c2                                                    ; 8012: cd c2 80    ...
    call sub_c80d0                                                    ; 8015: cd d0 80    ...
    call c80e5                                                        ; 8018: cd e5 80    ...
    ret                                                               ; 801b: c9          .

sub_c801c:
    ld a,(l9000)                                                      ; 801c: 3a 00 90    :..
    and 3                                                             ; 801f: e6 03       ..
    ld e,a                                                            ; 8021: 5f          _
    ld d,0                                                            ; 8022: 16 00       ..
    ld hl,l802b                                                       ; 8024: 21 2b 80    !+.
    add hl,de                                                         ; 8027: 19          .
    ld e,(hl)                                                         ; 8028: 5e          ^
    add hl,de                                                         ; 8029: 19          .
    jp (hl)                                                           ; 802a: e9          .

; A jump table of 4 offsets (for the JP (HL) at $802a), each the offset from itself to where it points
l802b:
    db sub_c802f - $                                                  ; 802b: 04          .
    db sub_c8032 - $                                                  ; 802c: 06          .
    db sub_c8035 - $                                                  ; 802d: 08          .
    db sub_c8038 - $                                                  ; 802e: 0a          .

sub_c802f:
    ld a,1                                                            ; 802f: 3e 01       >.
    ret                                                               ; 8031: c9          .

sub_c8032:
    ld a,2                                                            ; 8032: 3e 02       >.
    ret                                                               ; 8034: c9          .

sub_c8035:
    ld a,3                                                            ; 8035: 3e 03       >.
    ret                                                               ; 8037: c9          .

sub_c8038:
    ld a,4                                                            ; 8038: 3e 04       >.
    ret                                                               ; 803a: c9          .

sub_c803b:
    ld a,(l9000)                                                      ; 803b: 3a 00 90    :..
    cp 5                                                              ; 803e: fe 05       ..
    ret c                                                             ; 8040: d8          .
    cp 8                                                              ; 8041: fe 08       ..
    ret nc                                                            ; 8043: d0          .
    ld c,a                                                            ; 8044: 4f          O
    ld b,0                                                            ; 8045: 06 00       ..
    ld hl,l8052 - 5                                                   ; 8047: 21 4d 80    !M.
    add hl,bc                                                         ; 804a: 09          .
    ld c,(hl)                                                         ; 804b: 4e          N
    add hl,bc                                                         ; 804c: 09          .
    push hl                                                           ; 804d: e5          .
    ld hl,(l9000)                                                     ; 804e: 2a 00 90    *..
    ret                                                               ; 8051: c9          .

; A jump table of 3 offsets (for the RET at $8051), each the offset from itself to where it points
l8052:
    db sub_c8055 - $                                                  ; 8052: 03          .
    db sub_c8058 - $                                                  ; 8053: 05          .
    db sub_c805b - $                                                  ; 8054: 07          .

sub_c8055:
    ld b,5                                                            ; 8055: 06 05       ..
    ret                                                               ; 8057: c9          .

sub_c8058:
    ld b,6                                                            ; 8058: 06 06       ..
    ret                                                               ; 805a: c9          .

sub_c805b:
    ld b,7                                                            ; 805b: 06 07       ..
    ret                                                               ; 805d: c9          .

sub_c805e:
    ld a,(l9000)                                                      ; 805e: 3a 00 90    :..
    and 1                                                             ; 8061: e6 01       ..
    ld e,a                                                            ; 8063: 5f          _
    ld d,0                                                            ; 8064: 16 00       ..
    ld hl,l8070                                                       ; 8066: 21 70 80    !p.
    add hl,de                                                         ; 8069: 19          .
    ld e,(hl)                                                         ; 806a: 5e          ^
    add hl,de                                                         ; 806b: 19          .
    push hl                                                           ; 806c: e5          .
    jp c80e5                                                          ; 806d: c3 e5 80    ...

; A jump table of 2 offsets (for the JP at $806d), each the offset from itself to where it points
l8070:
    db sub_c8072 - $                                                  ; 8070: 02          .
    db sub_c8075 - $                                                  ; 8071: 04          .

sub_c8072:
    ld c,8                                                            ; 8072: 0e 08       ..
    ret                                                               ; 8074: c9          .

sub_c8075:
    ld c,9                                                            ; 8075: 0e 09       ..
    ret                                                               ; 8077: c9          .

sub_c8078:
    ld a,(l9000)                                                      ; 8078: 3a 00 90    :..
    cp 3                                                              ; 807b: fe 03       ..
    ret nc                                                            ; 807d: d0          .
    ld e,a                                                            ; 807e: 5f          _
    ld d,0                                                            ; 807f: 16 00       ..
    ld hl,l8089                                                       ; 8081: 21 89 80    !..
    add hl,de                                                         ; 8084: 19          .
    ld e,(hl)                                                         ; 8085: 5e          ^
    add hl,de                                                         ; 8086: 19          .
    ld a,(hl)                                                         ; 8087: 7e          ~
    ret                                                               ; 8088: c9          .

; A table of 3 offsets (for the LD at $8087), each the offset from itself to where it points
l8089:
    db l808c - $                                                      ; 8089: 03          .
    db l808d - $                                                      ; 808a: 03          .
    db l808f - $                                                      ; 808b: 04          .
l808c:
    db $0a                                                            ; 808c: 0a          .
l808d:
    db $14, $15                                                       ; 808d: 14 15       ..
l808f:
    db $1e, $1f, $20                                                  ; 808f: 1e 1f 20    ..

sub_c8092:
    ld a,(l9000)                                                      ; 8092: 3a 00 90    :..
    ld c,a                                                            ; 8095: 4f          O
    cp $20                                                            ; 8096: fe 20       .
    ret nc                                                            ; 8098: d0          .
    ld hl,l80a3                                                       ; 8099: 21 a3 80    !..
    ld b,0                                                            ; 809c: 06 00       ..
    add hl,bc                                                         ; 809e: 09          .
    ld c,(hl)                                                         ; 809f: 4e          N
    add hl,bc                                                         ; 80a0: 09          .
    push hl                                                           ; 80a1: e5          .
    ret                                                               ; 80a2: c9          .

; A jump table of 3 offsets (for the RET at $80a2), each the offset from itself to
; where it points. Its index can be 0 to 31, but the table ends at $80a6, where its 1st
; entry points
l80a3:
    db sub_c80a6 - $                                                  ; 80a3: 03          .
    db sub_c80a9 - $                                                  ; 80a4: 05          .
    db sub_c80ac - $                                                  ; 80a5: 07          .

sub_c80a6:
    ld d,$0a                                                          ; 80a6: 16 0a       ..
    ret                                                               ; 80a8: c9          .

sub_c80a9:
    ld d,$0b                                                          ; 80a9: 16 0b       ..
    ret                                                               ; 80ab: c9          .

sub_c80ac:
    ld d,$0c                                                          ; 80ac: 16 0c       ..
    ret                                                               ; 80ae: c9          .

sub_c80af:
    ld a,(l9000)                                                      ; 80af: 3a 00 90    :..
    sub $fd                                                           ; 80b2: d6 fd       ..
    jp c,c80e5                                                        ; 80b4: da e5 80    ...
    ld c,a                                                            ; 80b7: 4f          O
    ld b,0                                                            ; 80b8: 06 00       ..
    ld hl,l80c7                                                       ; 80ba: 21 c7 80    !..
    add hl,bc                                                         ; 80bd: 09          .
    ld c,(hl)                                                         ; 80be: 4e          N
    add hl,bc                                                         ; 80bf: 09          .
    jr c80c5                                                          ; 80c0: 18 03       ..

sub_c80c2:
    ld hl,(l9000)                                                     ; 80c2: 2a 00 90    *..
c80c5:
    ld a,(hl)                                                         ; 80c5: 7e          ~
    ret                                                               ; 80c6: c9          .

; A table of 3 offsets (for the LD at $80c5), each the offset from itself to where it points
l80c7:
    db l80ca - $                                                      ; 80c7: 03          .
    db l80cb - $                                                      ; 80c8: 03          .
    db l80cd - $                                                      ; 80c9: 04          .
l80ca:
    db $28                                                            ; 80ca: 28          (
l80cb:
    db $32, $33                                                       ; 80cb: 32 33       23
l80cd:
    db "<=>"                                                          ; 80cd: 3c 3d 3e    <=>

sub_c80d0:
    ld a,(l9000)                                                      ; 80d0: 3a 00 90    :..
    ld e,a                                                            ; 80d3: 5f          _
    ld d,0                                                            ; 80d4: 16 00       ..
    ld hl,$80dd                                                       ; 80d6: 21 dd 80    !..
    add hl,de                                                         ; 80d9: 19          .
    ld e,(hl)                                                         ; 80da: 5e          ^
    add hl,de                                                         ; 80db: 19          .
    jp (hl)                                                           ; 80dc: e9          .

    db 2, 4, $1e, $0d, $c9, $1e, $0e, $c9                             ; 80dd: 02 04 1e... ...

c80e5:
    ld a,(l9000)                                                      ; 80e5: 3a 00 90    :..
    ret                                                               ; 80e8: c9          .

pydis_end:

    assert (l802b) == $802b
    assert (l8052 - 5) == $804d
    assert (l8070) == $8070
    assert (l8089) == $8089
    assert (l80a3) == $80a3
    assert (l80c7) == $80c7

; Automatically generated labels:
;     c80c5
;     c80e5
;     l802b
;     l8052
;     l8070
;     l8089
;     l808c
;     l808d
;     l808f
;     l80a3
;     l80c7
;     l80ca
;     l80cb
;     l80cd
;     l9000
;     sub_c801c
;     sub_c802f
;     sub_c8032
;     sub_c8035
;     sub_c8038
;     sub_c803b
;     sub_c8055
;     sub_c8058
;     sub_c805b
;     sub_c805e
;     sub_c8072
;     sub_c8075
;     sub_c8078
;     sub_c8092
;     sub_c80a6
;     sub_c80a9
;     sub_c80ac
;     sub_c80af
;     sub_c80c2
;     sub_c80d0

; Stats:
;
;     Total size (Code + Data) = 233 bytes
;     Code                     = 195 bytes (84%)
;     Data                     = 38 bytes (16%)
;
;     Number of instructions   = 112
;     Number of data bytes     = 35 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 3 bytes
;     Number of strings        = 1

