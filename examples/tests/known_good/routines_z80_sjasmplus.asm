; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
l1234   equ $1234

    org $8000

pydis_start:
start:
    ld de,$0a                                                         ; 8000: 11 0a 00    ...
    ; Multiply HL by $0a
    call multiply_hl_by_de                                            ; 8003: cd 3e 80    .>.
    ; Set HL to $0a * H
    call multiply_e_by_h                                              ; 8006: cd 55 80    .U.
    ; Divide HL by C, giving the quotient in HL and the remainder in A
    call divide_hl_by_c                                               ; 8009: cd 61 80    .a.
    ; Convert A to binary-coded decimal
    call a_to_bcd                                                     ; 800c: cd 70 80    .p.
    ld (first),hl                                                     ; 800f: 22 08 81    "..
    ld (second),de                                                    ; 8012: ed 53 0a... .S.
    ; Set product (16 bits) to first (16 bits) * second (16 bits)
    call multiply_first_by_second                                     ; 8016: cd 7b 80    .{.
    call sub_c8089                                                    ; 8019: cd 89 80    ...
    ld hl,buffer                                                      ; 801c: 21 00 81    !..
    ld b,8                                                            ; 801f: 06 08       ..
    xor a                                                             ; 8021: af          .
    ; Set 8 bytes at buffer to 0
    call fill_bytes                                                   ; 8022: cd 8f 80    ...
    ; Copy B bytes from HL to DE
    call copy_bytes                                                   ; 8025: cd 94 80    ...
    ; Set the 16 bits at IX+2 to the byte at IX * the byte at IX+1
    call multiply                                                     ; 8028: cd 9b 80    ...
    ; Compare first (16 bits) with second (16 bits): the carry set if first < second,
    ; the zero flag if they're the same
    call compare_first_with_second                                    ; 802b: cd ab 80    ...
    call c80b6                                                        ; 802e: cd b6 80    ...
    call sub_c80be                                                    ; 8031: cd be 80    ...
    ; Compare HL with DE (signed): the carry set if HL < DE, the zero flag if they're
    ; the same
    call signed_compare_hl_with_de                                    ; 8034: cd c4 80    ...
    ; Set HL to E * H (signed)
    ; Set E to its absolute value
    call signed_multiply_e_by_h                                       ; 8037: cd d0 80    ...
    ; Negate DE:HL
    call negate                                                       ; 803a: cd f0 80    ...
    ret                                                               ; 803d: c9          .

multiply_hl_by_de:
    ; On Entry:
    ;     DE and HL are inputs
    ; On Exit:
    ;     C and DE are preserved
    ; Multiply HL by DE
    push bc                                                           ; 803e: c5          .
    ld b,$10                                                          ; 803f: 06 10       ..
    ld a,h                                                            ; 8041: 7c          |
    ld c,l                                                            ; 8042: 4d          M
    ld hl,0                                                           ; 8043: 21 00 00    !..
loop_c8046:
    add hl,hl                                                         ; 8046: 29          )
    jr c,c8053                                                        ; 8047: 38 0a       8.
    rl c                                                              ; 8049: cb 11       ..
    rla                                                               ; 804b: 17          .
    jr nc,c8051                                                       ; 804c: 30 03       0.
    add hl,de                                                         ; 804e: 19          .
    jr c,c8053                                                        ; 804f: 38 02       8.
c8051:
    djnz loop_c8046                                                   ; 8051: 10 f3       ..
c8053:
    pop bc                                                            ; 8053: c1          .
    ret                                                               ; 8054: c9          .

multiply_e_by_h:
    ; On Entry:
    ;     E and H are inputs
    ; On Exit:
    ;     B: 0
    ;     D: 0
    ;     A, C, E and IX are preserved
    ; Set HL to E * H
    ld d,0                                                            ; 8055: 16 00       ..
    ld l,d                                                            ; 8057: 6a          j
    ld b,8                                                            ; 8058: 06 08       ..
loop_c805a:
    add hl,hl                                                         ; 805a: 29          )
    jr nc,c805e                                                       ; 805b: 30 01       0.
    add hl,de                                                         ; 805d: 19          .
c805e:
    djnz loop_c805a                                                   ; 805e: 10 fa       ..
    ret                                                               ; 8060: c9          .

divide_hl_by_c:
    ; On Entry:
    ;     C and HL are inputs
    ; On Exit:
    ;     DE is preserved
    ; Divide HL by C, giving the quotient in HL and the remainder in A
    xor a                                                             ; 8061: af          .
    ld b,$10                                                          ; 8062: 06 10       ..
loop_c8064:
    add hl,hl                                                         ; 8064: 29          )
    rla                                                               ; 8065: 17          .
    jr c,c806b                                                        ; 8066: 38 03       8.
    cp c                                                              ; 8068: b9          .
    jr c,c806d                                                        ; 8069: 38 02       8.
c806b:
    sub c                                                             ; 806b: 91          .
    inc l                                                             ; 806c: 2c          ,
c806d:
    djnz loop_c8064                                                   ; 806d: 10 f5       ..
    ret                                                               ; 806f: c9          .

a_to_bcd:
    ; On Entry:
    ;     A is an input
    ; On Exit:
    ;     DE and HL are preserved
    ; Convert A to binary-coded decimal
    ld c,a                                                            ; 8070: 4f          O
    xor a                                                             ; 8071: af          .
    ld b,8                                                            ; 8072: 06 08       ..
loop_c8074:
    sla c                                                             ; 8074: cb 21       .!
    adc a,a                                                           ; 8076: 8f          .
    daa                                                               ; 8077: 27          '
    djnz loop_c8074                                                   ; 8078: 10 fa       ..
    ret                                                               ; 807a: c9          .

multiply_first_by_second:
    ; Set product (16 bits) to first (16 bits) * second (16 bits)
    ld hl,(first)                                                     ; 807b: 2a 08 81    *..
    ld de,(second)                                                    ; 807e: ed 5b 0a... .[.
    ; Multiply HL by DE
    call multiply_hl_by_de                                            ; 8082: cd 3e 80    .>.
    ld (product),hl                                                   ; 8085: 22 0c 81    "..
    ret                                                               ; 8088: c9          .

sub_c8089:
    ; On Entry:
    ;     DE and HL are inputs
    add hl,hl                                                         ; 8089: 29          )
    add hl,de                                                         ; 808a: 19          .
    call l1234                                                        ; 808b: cd 34 12    .4.
    ret                                                               ; 808e: c9          .

fill_bytes:
    ; On Entry:
    ;     A: 0
    ;     B and HL are inputs
    ; On Exit:
    ;     B: 0
    ;     C, DE and IX are preserved
    ; Set B bytes at HL to A
    ld (hl),a                                                         ; 808f: 77          w
    inc hl                                                            ; 8090: 23          #
    djnz fill_bytes                                                   ; 8091: 10 fc       ..
    ret                                                               ; 8093: c9          .

copy_bytes:
    ; On Entry:
    ;     B, DE and HL are inputs
    ; On Exit:
    ;     C and IX are preserved
    ; Copy B bytes from HL to DE
    ld a,(hl)                                                         ; 8094: 7e          ~
    ld (de),a                                                         ; 8095: 12          .
    inc hl                                                            ; 8096: 23          #
    inc de                                                            ; 8097: 13          .
    djnz copy_bytes                                                   ; 8098: 10 fa       ..
    ret                                                               ; 809a: c9          .

multiply:
    ; On Entry:
    ;     IX is an input
    ; On Exit:
    ;     B: 0
    ;     A and C are preserved
    ; Set the 16 bits at IX+2 to the byte at IX * the byte at IX+1
    ld h,(ix+0)                                                       ; 809b: dd 66 00    .f.
    ld e,(ix+1)                                                       ; 809e: dd 5e 01    .^.
    ; Set HL to E * H
    call multiply_e_by_h                                              ; 80a1: cd 55 80    .U.
    ld (ix+2),l                                                       ; 80a4: dd 75 02    .u.
    ld (ix+3),h                                                       ; 80a7: dd 74 03    .t.
    ret                                                               ; 80aa: c9          .

compare_first_with_second:
    ; On Entry:
    ;     A is an input
    ; On Exit:
    ;     BC is preserved
    ; Compare first (16 bits) with second (16 bits): the carry set if first < second,
    ; the zero flag if they're the same
    ld hl,(first)                                                     ; 80ab: 2a 08 81    *..
    ld de,(second)                                                    ; 80ae: ed 5b 0a... .[.
    ; Subtract DE from HL
    or a                                                              ; 80b2: b7          .
    sbc hl,de                                                         ; 80b3: ed 52       .R
    ret                                                               ; 80b5: c9          .

c80b6:
    ; On Entry:
    ;     B, DE and HL are inputs
    ; On Exit:
    ;     C is preserved
    ld a,(de)                                                         ; 80b6: 1a          .
    cp (hl)                                                           ; 80b7: be          .
    ret nz                                                            ; 80b8: c0          .
    inc hl                                                            ; 80b9: 23          #
    inc de                                                            ; 80ba: 13          .
    djnz c80b6                                                        ; 80bb: 10 f9       ..
    ret                                                               ; 80bd: c9          .

sub_c80be:
    ; On Entry:
    ;     BC and DE are inputs
    ; On Exit:
    ;     DE and HL are preserved
    ld a,c                                                            ; 80be: 79          y
    cp b                                                              ; 80bf: b8          .
    ret nz                                                            ; 80c0: c0          .
    ld a,e                                                            ; 80c1: 7b          {
    cp d                                                              ; 80c2: ba          .
    ret                                                               ; 80c3: c9          .

signed_compare_hl_with_de:
    ; On Entry:
    ;     DE and HL are inputs
    ; On Exit:
    ;     E is preserved
    ; Compare HL with DE (signed): the carry set if HL < DE, the zero flag if they're
    ; the same
    ld a,h                                                            ; 80c4: 7c          |
    xor d                                                             ; 80c5: aa          .
    jp m,c80cd                                                        ; 80c6: fa cd 80    ...
    ; Compare HL with DE (carry set if less, zero set if equal)
    sbc hl,de                                                         ; 80c9: ed 52       .R
    add hl,de                                                         ; 80cb: 19          .
    ret                                                               ; 80cc: c9          .

c80cd:
    ld a,h                                                            ; 80cd: 7c          |
    rla                                                               ; 80ce: 17          .
    ret                                                               ; 80cf: c9          .

signed_multiply_e_by_h:
    ; On Entry:
    ;     E and H are inputs
    ; Set HL to E * H (signed)
    ; Set E to its absolute value
    ld a,h                                                            ; 80d0: 7c          |
    xor e                                                             ; 80d1: ab          .
    push af                                                           ; 80d2: f5          .
    ld a,h                                                            ; 80d3: 7c          |
    or a                                                              ; 80d4: b7          .
    jp p,c80db                                                        ; 80d5: f2 db 80    ...
    neg                                                               ; 80d8: ed 44       .D
    ld h,a                                                            ; 80da: 67          g
c80db:
    ld a,e                                                            ; 80db: 7b          {
    or a                                                              ; 80dc: b7          .
    jp p,c80e3                                                        ; 80dd: f2 e3 80    ...
    neg                                                               ; 80e0: ed 44       .D
    ld e,a                                                            ; 80e2: 5f          _
c80e3:
    ; Set HL to E * H
    call multiply_e_by_h                                              ; 80e3: cd 55 80    .U.
    pop af                                                            ; 80e6: f1          .
    or a                                                              ; 80e7: b7          .
    ret p                                                             ; 80e8: f0          .
    ; Set A to -L
    xor a                                                             ; 80e9: af          .
    sub l                                                             ; 80ea: 95          .
    ld l,a                                                            ; 80eb: 6f          o
    ; Set A to $ff if the carry is set, otherwise 0
    sbc a,a                                                           ; 80ec: 9f          .
    sub h                                                             ; 80ed: 94          .
    ld h,a                                                            ; 80ee: 67          g
    ret                                                               ; 80ef: c9          .

negate:
    ; On Entry:
    ;     DE and HL are inputs
    ; Set A to -L
    ; Negate DE:HL
    xor a                                                             ; 80f0: af          .
    sub l                                                             ; 80f1: 95          .
    ld l,a                                                            ; 80f2: 6f          o
    ld a,0                                                            ; 80f3: 3e 00       >.
    sbc a,h                                                           ; 80f5: 9c          .
    ld h,a                                                            ; 80f6: 67          g
    ld a,0                                                            ; 80f7: 3e 00       >.
    sbc a,e                                                           ; 80f9: 9b          .
    ld e,a                                                            ; 80fa: 5f          _
    ld a,0                                                            ; 80fb: 3e 00       >.
    sbc a,d                                                           ; 80fd: 9a          .
    ld d,a                                                            ; 80fe: 57          W
    ret                                                               ; 80ff: c9          .

buffer:
    db 0, 0, 0, 0, 0, 0, 0, 0                                         ; 8100: 00 00 00... ...
first:
second equ first+2
product equ first+4
    dw 0, 0, 0                                                        ; 8108: 00 00 00... ...
pydis_end:

    assert (buffer) == $8100

; Automatically generated labels:
;     c8051
;     c8053
;     c805e
;     c806b
;     c806d
;     c80b6
;     c80cd
;     c80db
;     c80e3
;     l1234
;     loop_c8046
;     loop_c805a
;     loop_c8064
;     loop_c8074
;     sub_c8089
;     sub_c80be

; Stats:
;
;     Total size (Code + Data) = 270 bytes
;     Code                     = 256 bytes (95%)
;     Data                     = 14 bytes (5%)
;
;     Number of instructions   = 153
;     Number of data bytes     = 8 bytes
;     Number of data words     = 6 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

