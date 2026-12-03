; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
l1234   equ $1234

    org $8000

pydis_start:
start:
    call sub_c802c                                                    ; 8000: cd 2c 80    .,.
    call sub_c8043                                                    ; 8003: cd 43 80    .C.
    call sub_c804f                                                    ; 8006: cd 4f 80    .O.
    call sub_c805e                                                    ; 8009: cd 5e 80    .^.
    ld (first),hl                                                     ; 800c: 22 b2 80    "..
    ld (second),de                                                    ; 800f: ed 53 b4... .S.
    call sub_c8069                                                    ; 8013: cd 69 80    .i.
    call sub_c8077                                                    ; 8016: cd 77 80    .w.
    call c807d                                                        ; 8019: cd 7d 80    .}.
    call c8082                                                        ; 801c: cd 82 80    ...
    call sub_c8089                                                    ; 801f: cd 89 80    ...
    call sub_c8099                                                    ; 8022: cd 99 80    ...
    call c80a4                                                        ; 8025: cd a4 80    ...
    call sub_c80ac                                                    ; 8028: cd ac 80    ...
    ret                                                               ; 802b: c9          .

sub_c802c:
    ; On Entry:
    ;     DE and HL are inputs
    ; On Exit:
    ;     C and DE are preserved
    ; Multiply HL by DE
    push bc                                                           ; 802c: c5          .
    ld b,$10                                                          ; 802d: 06 10       ..
    ld a,h                                                            ; 802f: 7c          |
    ld c,l                                                            ; 8030: 4d          M
    ld hl,0                                                           ; 8031: 21 00 00    !..
loop_c8034:
    add hl,hl                                                         ; 8034: 29          )
    jr c,c8041                                                        ; 8035: 38 0a       8.
    rl c                                                              ; 8037: cb 11       ..
    rla                                                               ; 8039: 17          .
    jr nc,c803f                                                       ; 803a: 30 03       0.
    add hl,de                                                         ; 803c: 19          .
    jr c,c8041                                                        ; 803d: 38 02       8.
c803f:
    djnz loop_c8034                                                   ; 803f: 10 f3       ..
c8041:
    pop bc                                                            ; 8041: c1          .
    ret                                                               ; 8042: c9          .

sub_c8043:
    ; On Entry:
    ;     E and H are inputs
    ; On Exit:
    ;     B: 0
    ;     D: 0
    ;     A, C, E and IX are preserved
    ; Set HL to E * H
    ld d,0                                                            ; 8043: 16 00       ..
    ld l,d                                                            ; 8045: 6a          j
    ld b,8                                                            ; 8046: 06 08       ..
loop_c8048:
    add hl,hl                                                         ; 8048: 29          )
    jr nc,c804c                                                       ; 8049: 30 01       0.
    add hl,de                                                         ; 804b: 19          .
c804c:
    djnz loop_c8048                                                   ; 804c: 10 fa       ..
    ret                                                               ; 804e: c9          .

sub_c804f:
    ; On Entry:
    ;     C and HL are inputs
    ; On Exit:
    ;     DE is preserved
    ; Divide HL by C, giving the quotient in HL and the remainder in A
    xor a                                                             ; 804f: af          .
    ld b,$10                                                          ; 8050: 06 10       ..
loop_c8052:
    add hl,hl                                                         ; 8052: 29          )
    rla                                                               ; 8053: 17          .
    jr c,c8059                                                        ; 8054: 38 03       8.
    cp c                                                              ; 8056: b9          .
    jr c,c805b                                                        ; 8057: 38 02       8.
c8059:
    sub c                                                             ; 8059: 91          .
    inc l                                                             ; 805a: 2c          ,
c805b:
    djnz loop_c8052                                                   ; 805b: 10 f5       ..
    ret                                                               ; 805d: c9          .

sub_c805e:
    ; On Entry:
    ;     A is an input
    ; On Exit:
    ;     DE and HL are preserved
    ; Convert A to binary-coded decimal
    ld c,a                                                            ; 805e: 4f          O
    xor a                                                             ; 805f: af          .
    ld b,8                                                            ; 8060: 06 08       ..
loop_c8062:
    sla c                                                             ; 8062: cb 21       .!
    adc a,a                                                           ; 8064: 8f          .
    daa                                                               ; 8065: 27          '
    djnz loop_c8062                                                   ; 8066: 10 fa       ..
    ret                                                               ; 8068: c9          .

sub_c8069:
    ; Set product (16 bits) to first (16 bits) * second (16 bits)
    ld hl,(first)                                                     ; 8069: 2a b2 80    *..
    ld de,(second)                                                    ; 806c: ed 5b b4... .[.
    call sub_c802c                                                    ; 8070: cd 2c 80    .,.
    ld (product),hl                                                   ; 8073: 22 b6 80    "..
    ret                                                               ; 8076: c9          .

sub_c8077:
    ; On Entry:
    ;     DE and HL are inputs
    add hl,hl                                                         ; 8077: 29          )
    add hl,de                                                         ; 8078: 19          .
    call l1234                                                        ; 8079: cd 34 12    .4.
    ret                                                               ; 807c: c9          .

c807d:
    ; On Entry:
    ;     A, B and HL are inputs
    ; On Exit:
    ;     BC, DE and IX are preserved
    ; Set B bytes at HL to A
    ld (hl),a                                                         ; 807d: 77          w
    inc hl                                                            ; 807e: 23          #
    djnz c807d                                                        ; 807f: 10 fc       ..
    ret                                                               ; 8081: c9          .

c8082:
    ; On Entry:
    ;     B, DE and HL are inputs
    ; On Exit:
    ;     C and IX are preserved
    ; Copy B bytes from HL to DE
    ld a,(hl)                                                         ; 8082: 7e          ~
    ld (de),a                                                         ; 8083: 12          .
    inc hl                                                            ; 8084: 23          #
    inc de                                                            ; 8085: 13          .
    djnz c8082                                                        ; 8086: 10 fa       ..
    ret                                                               ; 8088: c9          .

sub_c8089:
    ; On Entry:
    ;     IX is an input
    ; On Exit:
    ;     B: 0
    ;     A and C are preserved
    ; Set the 16 bits at IX+2 to the byte at IX * the byte at IX+1
    ld h,(ix+0)                                                       ; 8089: dd 66 00    .f.
    ld e,(ix+1)                                                       ; 808c: dd 5e 01    .^.
    call sub_c8043                                                    ; 808f: cd 43 80    .C.
    ld (ix+2),l                                                       ; 8092: dd 75 02    .u.
    ld (ix+3),h                                                       ; 8095: dd 74 03    .t.
    ret                                                               ; 8098: c9          .

sub_c8099:
    ; On Entry:
    ;     A is an input
    ; On Exit:
    ;     BC is preserved
    ; Compare first (16 bits) with second (16 bits): the carry set if first < second,
    ; the zero flag if they're the same
    ld hl,(first)                                                     ; 8099: 2a b2 80    *..
    ld de,(second)                                                    ; 809c: ed 5b b4... .[.
    ; Subtract DE from HL
    or a                                                              ; 80a0: b7          .
    sbc hl,de                                                         ; 80a1: ed 52       .R
    ret                                                               ; 80a3: c9          .

c80a4:
    ; On Entry:
    ;     B, DE and HL are inputs
    ; On Exit:
    ;     BC is preserved
    ld a,(de)                                                         ; 80a4: 1a          .
    cp (hl)                                                           ; 80a5: be          .
    ret nz                                                            ; 80a6: c0          .
    inc hl                                                            ; 80a7: 23          #
    inc de                                                            ; 80a8: 13          .
    djnz c80a4                                                        ; 80a9: 10 f9       ..
    ret                                                               ; 80ab: c9          .

sub_c80ac:
    ; On Entry:
    ;     BC and DE are inputs
    ld a,c                                                            ; 80ac: 79          y
    cp b                                                              ; 80ad: b8          .
    ret nz                                                            ; 80ae: c0          .
    ld a,e                                                            ; 80af: 7b          {
    cp d                                                              ; 80b0: ba          .
    ret                                                               ; 80b1: c9          .

first:
second equ first+2
product equ first+4
    dw 0, 0, 0                                                        ; 80b2: 00 00 00... ...
pydis_end:


; Automatically generated labels:
;     c803f
;     c8041
;     c804c
;     c8059
;     c805b
;     c807d
;     c8082
;     c80a4
;     l1234
;     loop_c8034
;     loop_c8048
;     loop_c8052
;     loop_c8062
;     sub_c802c
;     sub_c8043
;     sub_c804f
;     sub_c805e
;     sub_c8069
;     sub_c8077
;     sub_c8089
;     sub_c8099
;     sub_c80ac

; Stats:
;
;     Total size (Code + Data) = 184 bytes
;     Code                     = 178 bytes (97%)
;     Data                     = 6 bytes (3%)
;
;     Number of instructions   = 100
;     Number of data bytes     = 0 bytes
;     Number of data words     = 6 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

