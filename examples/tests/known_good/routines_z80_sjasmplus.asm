; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
l1234   equ $1234

    org $8000

pydis_start:
start:
    ld de,$0a                                                         ; 8000: 11 0a 00    ...
    ; Multiply HL by $0a
    call multiply_hl_by_de                                            ; 8003: cd 47 80    .G.
    ; Set HL to $0a * H
    call multiply_e_by_h                                              ; 8006: cd 5e 80    .^.
    ; Divide HL by C, giving the quotient in HL and the remainder in A
    call divide_hl_by_c                                               ; 8009: cd 6a 80    .j.
    ; Convert A to binary-coded decimal
    call a_to_bcd                                                     ; 800c: cd 79 80    .y.
    ld (first),hl                                                     ; 800f: 22 2d 81    "-.
    ld (second),de                                                    ; 8012: ed 53 2f... .S/
    ; Set product (16 bits) to first (16 bits) * second (16 bits)
    call multiply_first_by_second                                     ; 8016: cd 84 80    ...
    call sub_c8092                                                    ; 8019: cd 92 80    ...
    ld hl,buffer                                                      ; 801c: 21 25 81    !%.
    ld b,8                                                            ; 801f: 06 08       ..
    xor a                                                             ; 8021: af          .
    ; Set 8 bytes at buffer to 0
    call fill_bytes                                                   ; 8022: cd 98 80    ...
    ; Copy B bytes from HL to DE
    call copy_bytes                                                   ; 8025: cd 9d 80    ...
    ; Set the 16 bits at IX+2 to the byte at IX * the byte at IX+1
    call multiply                                                     ; 8028: cd a4 80    ...
    ; Compare first (16 bits) with second (16 bits): the carry set if first < second,
    ; the zero flag if they're the same
    call compare_first_with_second                                    ; 802b: cd b4 80    ...
    call c80bf                                                        ; 802e: cd bf 80    ...
    call sub_c80c7                                                    ; 8031: cd c7 80    ...
    ; Compare HL with DE (signed): the carry set if HL < DE, the zero flag if they're
    ; the same
    call signed_compare_hl_with_de                                    ; 8034: cd cd 80    ...
    ; Set HL to E * H (signed)
    ; Set E to its absolute value
    call signed_multiply_e_by_h                                       ; 8037: cd d9 80    ...
    ; Negate DE:HL
    call negate                                                       ; 803a: cd f9 80    ...
    ; Set B to the length of the string at HL (up to a 0)
    call string_length                                                ; 803d: cd 09 81    ...
    ; Copy the string at HL, and the CR at its end, to DE
    call copy_string                                                  ; 8040: cd 12 81    ...
    ; Compare the strings at DE and HL, up to a CR: the zero flag set if they're the
    ; same, the carry set if the first is less
    call compare_strings                                              ; 8043: cd 1b 81    ...
    ret                                                               ; 8046: c9          .

multiply_hl_by_de:
    ; On Entry:
    ;     DE and HL are inputs
    ; On Exit:
    ;     C and DE are preserved
    ; Multiply HL by DE
    push bc                                                           ; 8047: c5          .
    ld b,$10                                                          ; 8048: 06 10       ..
    ld a,h                                                            ; 804a: 7c          |
    ld c,l                                                            ; 804b: 4d          M
    ld hl,0                                                           ; 804c: 21 00 00    !..
loop_c804f:
    add hl,hl                                                         ; 804f: 29          )
    jr c,c805c                                                        ; 8050: 38 0a       8.
    rl c                                                              ; 8052: cb 11       ..
    rla                                                               ; 8054: 17          .
    jr nc,c805a                                                       ; 8055: 30 03       0.
    add hl,de                                                         ; 8057: 19          .
    jr c,c805c                                                        ; 8058: 38 02       8.
c805a:
    djnz loop_c804f                                                   ; 805a: 10 f3       ..
c805c:
    pop bc                                                            ; 805c: c1          .
    ret                                                               ; 805d: c9          .

multiply_e_by_h:
    ; On Entry:
    ;     E and H are inputs
    ; On Exit:
    ;     B: 0
    ;     D: 0
    ;     A, C, E and IX are preserved
    ; Set HL to E * H
    ld d,0                                                            ; 805e: 16 00       ..
    ld l,d                                                            ; 8060: 6a          j
    ld b,8                                                            ; 8061: 06 08       ..
loop_c8063:
    add hl,hl                                                         ; 8063: 29          )
    jr nc,c8067                                                       ; 8064: 30 01       0.
    add hl,de                                                         ; 8066: 19          .
c8067:
    djnz loop_c8063                                                   ; 8067: 10 fa       ..
    ret                                                               ; 8069: c9          .

divide_hl_by_c:
    ; On Entry:
    ;     C and HL are inputs
    ; On Exit:
    ;     DE is preserved
    ; Divide HL by C, giving the quotient in HL and the remainder in A
    xor a                                                             ; 806a: af          .
    ld b,$10                                                          ; 806b: 06 10       ..
loop_c806d:
    add hl,hl                                                         ; 806d: 29          )
    rla                                                               ; 806e: 17          .
    jr c,c8074                                                        ; 806f: 38 03       8.
    cp c                                                              ; 8071: b9          .
    jr c,c8076                                                        ; 8072: 38 02       8.
c8074:
    sub c                                                             ; 8074: 91          .
    inc l                                                             ; 8075: 2c          ,
c8076:
    djnz loop_c806d                                                   ; 8076: 10 f5       ..
    ret                                                               ; 8078: c9          .

a_to_bcd:
    ; On Entry:
    ;     A is an input
    ; On Exit:
    ;     DE and HL are preserved
    ; Convert A to binary-coded decimal
    ld c,a                                                            ; 8079: 4f          O
    xor a                                                             ; 807a: af          .
    ld b,8                                                            ; 807b: 06 08       ..
loop_c807d:
    sla c                                                             ; 807d: cb 21       .!
    adc a,a                                                           ; 807f: 8f          .
    daa                                                               ; 8080: 27          '
    djnz loop_c807d                                                   ; 8081: 10 fa       ..
    ret                                                               ; 8083: c9          .

multiply_first_by_second:
    ; Set product (16 bits) to first (16 bits) * second (16 bits)
    ld hl,(first)                                                     ; 8084: 2a 2d 81    *-.
    ld de,(second)                                                    ; 8087: ed 5b 2f... .[/
    ; Multiply HL by DE
    call multiply_hl_by_de                                            ; 808b: cd 47 80    .G.
    ld (product),hl                                                   ; 808e: 22 31 81    "1.
    ret                                                               ; 8091: c9          .

sub_c8092:
    ; On Entry:
    ;     DE and HL are inputs
    add hl,hl                                                         ; 8092: 29          )
    add hl,de                                                         ; 8093: 19          .
    call l1234                                                        ; 8094: cd 34 12    .4.
    ret                                                               ; 8097: c9          .

fill_bytes:
    ; On Entry:
    ;     A: 0
    ;     B and HL are inputs
    ; On Exit:
    ;     B: 0
    ;     C, DE and IX are preserved
    ; Set B bytes at HL to A
    ld (hl),a                                                         ; 8098: 77          w
    inc hl                                                            ; 8099: 23          #
    djnz fill_bytes                                                   ; 809a: 10 fc       ..
    ret                                                               ; 809c: c9          .

copy_bytes:
    ; On Entry:
    ;     B, DE and HL are inputs
    ; On Exit:
    ;     C and IX are preserved
    ; Copy B bytes from HL to DE
    ld a,(hl)                                                         ; 809d: 7e          ~
    ld (de),a                                                         ; 809e: 12          .
    inc hl                                                            ; 809f: 23          #
    inc de                                                            ; 80a0: 13          .
    djnz copy_bytes                                                   ; 80a1: 10 fa       ..
    ret                                                               ; 80a3: c9          .

multiply:
    ; On Entry:
    ;     IX is an input
    ; On Exit:
    ;     B: 0
    ;     A and C are preserved
    ; Set the 16 bits at IX+2 to the byte at IX * the byte at IX+1
    ld h,(ix+0)                                                       ; 80a4: dd 66 00    .f.
    ld e,(ix+1)                                                       ; 80a7: dd 5e 01    .^.
    ; Set HL to E * H
    call multiply_e_by_h                                              ; 80aa: cd 5e 80    .^.
    ld (ix+2),l                                                       ; 80ad: dd 75 02    .u.
    ld (ix+3),h                                                       ; 80b0: dd 74 03    .t.
    ret                                                               ; 80b3: c9          .

compare_first_with_second:
    ; On Entry:
    ;     A is an input
    ; On Exit:
    ;     BC is preserved
    ; Compare first (16 bits) with second (16 bits): the carry set if first < second,
    ; the zero flag if they're the same
    ld hl,(first)                                                     ; 80b4: 2a 2d 81    *-.
    ld de,(second)                                                    ; 80b7: ed 5b 2f... .[/
    ; Subtract DE from HL
    or a                                                              ; 80bb: b7          .
    sbc hl,de                                                         ; 80bc: ed 52       .R
    ret                                                               ; 80be: c9          .

c80bf:
    ; On Entry:
    ;     B, DE and HL are inputs
    ; On Exit:
    ;     C is preserved
    ld a,(de)                                                         ; 80bf: 1a          .
    cp (hl)                                                           ; 80c0: be          .
    ret nz                                                            ; 80c1: c0          .
    inc hl                                                            ; 80c2: 23          #
    inc de                                                            ; 80c3: 13          .
    djnz c80bf                                                        ; 80c4: 10 f9       ..
    ret                                                               ; 80c6: c9          .

sub_c80c7:
    ; On Entry:
    ;     BC and DE are inputs
    ; On Exit:
    ;     DE and HL are preserved
    ld a,c                                                            ; 80c7: 79          y
    cp b                                                              ; 80c8: b8          .
    ret nz                                                            ; 80c9: c0          .
    ld a,e                                                            ; 80ca: 7b          {
    cp d                                                              ; 80cb: ba          .
    ret                                                               ; 80cc: c9          .

signed_compare_hl_with_de:
    ; On Entry:
    ;     DE and HL are inputs
    ; On Exit:
    ;     E is preserved
    ; Compare HL with DE (signed): the carry set if HL < DE, the zero flag if they're
    ; the same
    ld a,h                                                            ; 80cd: 7c          |
    xor d                                                             ; 80ce: aa          .
    jp m,c80d6                                                        ; 80cf: fa d6 80    ...
    ; Compare HL with DE (carry set if less, zero set if equal)
    sbc hl,de                                                         ; 80d2: ed 52       .R
    add hl,de                                                         ; 80d4: 19          .
    ret                                                               ; 80d5: c9          .

c80d6:
    ld a,h                                                            ; 80d6: 7c          |
    rla                                                               ; 80d7: 17          .
    ret                                                               ; 80d8: c9          .

signed_multiply_e_by_h:
    ; On Entry:
    ;     E and H are inputs
    ; Set HL to E * H (signed)
    ; Set E to its absolute value
    ld a,h                                                            ; 80d9: 7c          |
    xor e                                                             ; 80da: ab          .
    push af                                                           ; 80db: f5          .
    ld a,h                                                            ; 80dc: 7c          |
    or a                                                              ; 80dd: b7          .
    jp p,c80e4                                                        ; 80de: f2 e4 80    ...
    neg                                                               ; 80e1: ed 44       .D
    ld h,a                                                            ; 80e3: 67          g
c80e4:
    ld a,e                                                            ; 80e4: 7b          {
    or a                                                              ; 80e5: b7          .
    jp p,c80ec                                                        ; 80e6: f2 ec 80    ...
    neg                                                               ; 80e9: ed 44       .D
    ld e,a                                                            ; 80eb: 5f          _
c80ec:
    ; Set HL to E * H
    call multiply_e_by_h                                              ; 80ec: cd 5e 80    .^.
    pop af                                                            ; 80ef: f1          .
    or a                                                              ; 80f0: b7          .
    ret p                                                             ; 80f1: f0          .
    ; Set A to -L
    xor a                                                             ; 80f2: af          .
    sub l                                                             ; 80f3: 95          .
    ld l,a                                                            ; 80f4: 6f          o
    ; Set A to $ff if the carry is set, otherwise 0
    sbc a,a                                                           ; 80f5: 9f          .
    sub h                                                             ; 80f6: 94          .
    ld h,a                                                            ; 80f7: 67          g
    ret                                                               ; 80f8: c9          .

negate:
    ; On Entry:
    ;     DE and HL are inputs
    ; Set A to -L
    ; Negate DE:HL
    xor a                                                             ; 80f9: af          .
    sub l                                                             ; 80fa: 95          .
    ld l,a                                                            ; 80fb: 6f          o
    ld a,0                                                            ; 80fc: 3e 00       >.
    sbc a,h                                                           ; 80fe: 9c          .
    ld h,a                                                            ; 80ff: 67          g
    ld a,0                                                            ; 8100: 3e 00       >.
    sbc a,e                                                           ; 8102: 9b          .
    ld e,a                                                            ; 8103: 5f          _
    ld a,0                                                            ; 8104: 3e 00       >.
    sbc a,d                                                           ; 8106: 9a          .
    ld d,a                                                            ; 8107: 57          W
    ret                                                               ; 8108: c9          .

string_length:
    ; On Entry:
    ;     HL is an input
    ; On Exit:
    ;     DE is preserved
    ; Set B to the length of the string at HL (up to a 0)
    ld b,0                                                            ; 8109: 06 00       ..
loop_c810b:
    ld a,(hl)                                                         ; 810b: 7e          ~
    or a                                                              ; 810c: b7          .
    ret z                                                             ; 810d: c8          .
    inc hl                                                            ; 810e: 23          #
    inc b                                                             ; 810f: 04          .
    jr loop_c810b                                                     ; 8110: 18 f9       ..

copy_string:
    ; On Entry:
    ;     DE and HL are inputs
    ; Copy the string at HL, and the CR at its end, to DE
    ld a,(hl)                                                         ; 8112: 7e          ~
    ld (de),a                                                         ; 8113: 12          .
    inc hl                                                            ; 8114: 23          #
    inc de                                                            ; 8115: 13          .
    cp $0d                                                            ; 8116: fe 0d       ..
    jr nz,copy_string                                                 ; 8118: 20 f8        .
    ret                                                               ; 811a: c9          .

compare_strings:
    ; On Entry:
    ;     DE and HL are inputs
    ; Compare the strings at DE and HL, up to a CR: the zero flag set if they're the
    ; same, the carry set if the first is less
    ld a,(de)                                                         ; 811b: 1a          .
    cp (hl)                                                           ; 811c: be          .
    ret nz                                                            ; 811d: c0          .
    cp $0d                                                            ; 811e: fe 0d       ..
    ret z                                                             ; 8120: c8          .
    inc hl                                                            ; 8121: 23          #
    inc de                                                            ; 8122: 13          .
    jr compare_strings                                                ; 8123: 18 f6       ..

buffer:
    db 0, 0, 0, 0, 0, 0, 0, 0                                         ; 8125: 00 00 00... ...
first:
second equ first+2
product equ first+4
    dw 0, 0, 0                                                        ; 812d: 00 00 00... ...
pydis_end:

    assert (buffer) == $8125

; Automatically generated labels:
;     c805a
;     c805c
;     c8067
;     c8074
;     c8076
;     c80bf
;     c80d6
;     c80e4
;     c80ec
;     l1234
;     loop_c804f
;     loop_c8063
;     loop_c806d
;     loop_c807d
;     loop_c810b
;     sub_c8092
;     sub_c80c7

; Stats:
;
;     Total size (Code + Data) = 307 bytes
;     Code                     = 293 bytes (95%)
;     Data                     = 14 bytes (5%)
;
;     Number of instructions   = 178
;     Number of data bytes     = 8 bytes
;     Number of data words     = 6 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

