; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
l1234   equ $1234

    org $8000

pydis_start:
start:
    call sub_c8035                                                    ; 8000: cd 35 80    .5.
    call sub_c804c                                                    ; 8003: cd 4c 80    .L.
    call sub_c8058                                                    ; 8006: cd 58 80    .X.
    call sub_c8067                                                    ; 8009: cd 67 80    .g.
    ld (first),hl                                                     ; 800c: 22 f7 80    "..
    ld (second),de                                                    ; 800f: ed 53 f9... .S.
    call sub_c8072                                                    ; 8013: cd 72 80    .r.
    call sub_c8080                                                    ; 8016: cd 80 80    ...
    call c8086                                                        ; 8019: cd 86 80    ...
    call c808b                                                        ; 801c: cd 8b 80    ...
    call sub_c8092                                                    ; 801f: cd 92 80    ...
    call sub_c80a2                                                    ; 8022: cd a2 80    ...
    call c80ad                                                        ; 8025: cd ad 80    ...
    call sub_c80b5                                                    ; 8028: cd b5 80    ...
    call sub_c80bb                                                    ; 802b: cd bb 80    ...
    call sub_c80c7                                                    ; 802e: cd c7 80    ...
    call sub_c80e7                                                    ; 8031: cd e7 80    ...
    ret                                                               ; 8034: c9          .

sub_c8035:
    ; On Entry:
    ;     DE and HL are inputs
    ; On Exit:
    ;     C and DE are preserved
    ; Multiply HL by DE
    push bc                                                           ; 8035: c5          .
    ld b,$10                                                          ; 8036: 06 10       ..
    ld a,h                                                            ; 8038: 7c          |
    ld c,l                                                            ; 8039: 4d          M
    ld hl,0                                                           ; 803a: 21 00 00    !..
loop_c803d:
    add hl,hl                                                         ; 803d: 29          )
    jr c,c804a                                                        ; 803e: 38 0a       8.
    rl c                                                              ; 8040: cb 11       ..
    rla                                                               ; 8042: 17          .
    jr nc,c8048                                                       ; 8043: 30 03       0.
    add hl,de                                                         ; 8045: 19          .
    jr c,c804a                                                        ; 8046: 38 02       8.
c8048:
    djnz loop_c803d                                                   ; 8048: 10 f3       ..
c804a:
    pop bc                                                            ; 804a: c1          .
    ret                                                               ; 804b: c9          .

sub_c804c:
    ; On Entry:
    ;     E and H are inputs
    ; On Exit:
    ;     B: 0
    ;     D: 0
    ;     A, C, E and IX are preserved
    ; Set HL to E * H
    ld d,0                                                            ; 804c: 16 00       ..
    ld l,d                                                            ; 804e: 6a          j
    ld b,8                                                            ; 804f: 06 08       ..
loop_c8051:
    add hl,hl                                                         ; 8051: 29          )
    jr nc,c8055                                                       ; 8052: 30 01       0.
    add hl,de                                                         ; 8054: 19          .
c8055:
    djnz loop_c8051                                                   ; 8055: 10 fa       ..
    ret                                                               ; 8057: c9          .

sub_c8058:
    ; On Entry:
    ;     C and HL are inputs
    ; On Exit:
    ;     DE is preserved
    ; Divide HL by C, giving the quotient in HL and the remainder in A
    xor a                                                             ; 8058: af          .
    ld b,$10                                                          ; 8059: 06 10       ..
loop_c805b:
    add hl,hl                                                         ; 805b: 29          )
    rla                                                               ; 805c: 17          .
    jr c,c8062                                                        ; 805d: 38 03       8.
    cp c                                                              ; 805f: b9          .
    jr c,c8064                                                        ; 8060: 38 02       8.
c8062:
    sub c                                                             ; 8062: 91          .
    inc l                                                             ; 8063: 2c          ,
c8064:
    djnz loop_c805b                                                   ; 8064: 10 f5       ..
    ret                                                               ; 8066: c9          .

sub_c8067:
    ; On Entry:
    ;     A is an input
    ; On Exit:
    ;     DE and HL are preserved
    ; Convert A to binary-coded decimal
    ld c,a                                                            ; 8067: 4f          O
    xor a                                                             ; 8068: af          .
    ld b,8                                                            ; 8069: 06 08       ..
loop_c806b:
    sla c                                                             ; 806b: cb 21       .!
    adc a,a                                                           ; 806d: 8f          .
    daa                                                               ; 806e: 27          '
    djnz loop_c806b                                                   ; 806f: 10 fa       ..
    ret                                                               ; 8071: c9          .

sub_c8072:
    ; Set product (16 bits) to first (16 bits) * second (16 bits)
    ld hl,(first)                                                     ; 8072: 2a f7 80    *..
    ld de,(second)                                                    ; 8075: ed 5b f9... .[.
    call sub_c8035                                                    ; 8079: cd 35 80    .5.
    ld (product),hl                                                   ; 807c: 22 fb 80    "..
    ret                                                               ; 807f: c9          .

sub_c8080:
    ; On Entry:
    ;     DE and HL are inputs
    add hl,hl                                                         ; 8080: 29          )
    add hl,de                                                         ; 8081: 19          .
    call l1234                                                        ; 8082: cd 34 12    .4.
    ret                                                               ; 8085: c9          .

c8086:
    ; On Entry:
    ;     A, B and HL are inputs
    ; On Exit:
    ;     BC, DE and IX are preserved
    ; Set B bytes at HL to A
    ld (hl),a                                                         ; 8086: 77          w
    inc hl                                                            ; 8087: 23          #
    djnz c8086                                                        ; 8088: 10 fc       ..
    ret                                                               ; 808a: c9          .

c808b:
    ; On Entry:
    ;     B, DE and HL are inputs
    ; On Exit:
    ;     C and IX are preserved
    ; Copy B bytes from HL to DE
    ld a,(hl)                                                         ; 808b: 7e          ~
    ld (de),a                                                         ; 808c: 12          .
    inc hl                                                            ; 808d: 23          #
    inc de                                                            ; 808e: 13          .
    djnz c808b                                                        ; 808f: 10 fa       ..
    ret                                                               ; 8091: c9          .

sub_c8092:
    ; On Entry:
    ;     IX is an input
    ; On Exit:
    ;     B: 0
    ;     A and C are preserved
    ; Set the 16 bits at IX+2 to the byte at IX * the byte at IX+1
    ld h,(ix+0)                                                       ; 8092: dd 66 00    .f.
    ld e,(ix+1)                                                       ; 8095: dd 5e 01    .^.
    call sub_c804c                                                    ; 8098: cd 4c 80    .L.
    ld (ix+2),l                                                       ; 809b: dd 75 02    .u.
    ld (ix+3),h                                                       ; 809e: dd 74 03    .t.
    ret                                                               ; 80a1: c9          .

sub_c80a2:
    ; On Entry:
    ;     A is an input
    ; On Exit:
    ;     BC is preserved
    ; Compare first (16 bits) with second (16 bits): the carry set if first < second,
    ; the zero flag if they're the same
    ld hl,(first)                                                     ; 80a2: 2a f7 80    *..
    ld de,(second)                                                    ; 80a5: ed 5b f9... .[.
    ; Subtract DE from HL
    or a                                                              ; 80a9: b7          .
    sbc hl,de                                                         ; 80aa: ed 52       .R
    ret                                                               ; 80ac: c9          .

c80ad:
    ; On Entry:
    ;     B, DE and HL are inputs
    ; On Exit:
    ;     BC is preserved
    ld a,(de)                                                         ; 80ad: 1a          .
    cp (hl)                                                           ; 80ae: be          .
    ret nz                                                            ; 80af: c0          .
    inc hl                                                            ; 80b0: 23          #
    inc de                                                            ; 80b1: 13          .
    djnz c80ad                                                        ; 80b2: 10 f9       ..
    ret                                                               ; 80b4: c9          .

sub_c80b5:
    ; On Entry:
    ;     BC and DE are inputs
    ; On Exit:
    ;     DE and HL are preserved
    ld a,c                                                            ; 80b5: 79          y
    cp b                                                              ; 80b6: b8          .
    ret nz                                                            ; 80b7: c0          .
    ld a,e                                                            ; 80b8: 7b          {
    cp d                                                              ; 80b9: ba          .
    ret                                                               ; 80ba: c9          .

sub_c80bb:
    ; On Entry:
    ;     DE and HL are inputs
    ; On Exit:
    ;     E is preserved
    ; Compare HL with DE (signed): the carry set if HL < DE, the zero flag if they're
    ; the same
    ld a,h                                                            ; 80bb: 7c          |
    xor d                                                             ; 80bc: aa          .
    jp m,c80c4                                                        ; 80bd: fa c4 80    ...
    ; Compare HL with DE (carry set if less, zero set if equal)
    sbc hl,de                                                         ; 80c0: ed 52       .R
    add hl,de                                                         ; 80c2: 19          .
    ret                                                               ; 80c3: c9          .

c80c4:
    ld a,h                                                            ; 80c4: 7c          |
    rla                                                               ; 80c5: 17          .
    ret                                                               ; 80c6: c9          .

sub_c80c7:
    ; On Entry:
    ;     E and H are inputs
    ; Set HL to E * H (signed)
    ; Set E to its absolute value
    ld a,h                                                            ; 80c7: 7c          |
    xor e                                                             ; 80c8: ab          .
    push af                                                           ; 80c9: f5          .
    ld a,h                                                            ; 80ca: 7c          |
    or a                                                              ; 80cb: b7          .
    jp p,c80d2                                                        ; 80cc: f2 d2 80    ...
    neg                                                               ; 80cf: ed 44       .D
    ld h,a                                                            ; 80d1: 67          g
c80d2:
    ld a,e                                                            ; 80d2: 7b          {
    or a                                                              ; 80d3: b7          .
    jp p,c80da                                                        ; 80d4: f2 da 80    ...
    neg                                                               ; 80d7: ed 44       .D
    ld e,a                                                            ; 80d9: 5f          _
c80da:
    call sub_c804c                                                    ; 80da: cd 4c 80    .L.
    pop af                                                            ; 80dd: f1          .
    or a                                                              ; 80de: b7          .
    ret p                                                             ; 80df: f0          .
    ; Set A to -L
    xor a                                                             ; 80e0: af          .
    sub l                                                             ; 80e1: 95          .
    ld l,a                                                            ; 80e2: 6f          o
    ; Set A to $ff if the carry is set, otherwise 0
    sbc a,a                                                           ; 80e3: 9f          .
    sub h                                                             ; 80e4: 94          .
    ld h,a                                                            ; 80e5: 67          g
    ret                                                               ; 80e6: c9          .

sub_c80e7:
    ; On Entry:
    ;     DE and HL are inputs
    ; Set A to -L
    ; Negate DE:HL
    xor a                                                             ; 80e7: af          .
    sub l                                                             ; 80e8: 95          .
    ld l,a                                                            ; 80e9: 6f          o
    ld a,0                                                            ; 80ea: 3e 00       >.
    sbc a,h                                                           ; 80ec: 9c          .
    ld h,a                                                            ; 80ed: 67          g
    ld a,0                                                            ; 80ee: 3e 00       >.
    sbc a,e                                                           ; 80f0: 9b          .
    ld e,a                                                            ; 80f1: 5f          _
    ld a,0                                                            ; 80f2: 3e 00       >.
    sbc a,d                                                           ; 80f4: 9a          .
    ld d,a                                                            ; 80f5: 57          W
    ret                                                               ; 80f6: c9          .

first:
second equ first+2
product equ first+4
    dw 0, 0, 0                                                        ; 80f7: 00 00 00... ...
pydis_end:


; Automatically generated labels:
;     c8048
;     c804a
;     c8055
;     c8062
;     c8064
;     c8086
;     c808b
;     c80ad
;     c80c4
;     c80d2
;     c80da
;     l1234
;     loop_c803d
;     loop_c8051
;     loop_c805b
;     loop_c806b
;     sub_c8035
;     sub_c804c
;     sub_c8058
;     sub_c8067
;     sub_c8072
;     sub_c8080
;     sub_c8092
;     sub_c80a2
;     sub_c80b5
;     sub_c80bb
;     sub_c80c7
;     sub_c80e7

; Stats:
;
;     Total size (Code + Data) = 253 bytes
;     Code                     = 247 bytes (98%)
;     Data                     = 6 bytes (2%)
;
;     Number of instructions   = 149
;     Number of data bytes     = 0 bytes
;     Number of data words     = 6 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

