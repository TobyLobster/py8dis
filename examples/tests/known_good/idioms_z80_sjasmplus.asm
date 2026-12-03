; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

    org $8000

pydis_start:
start:
    dw sub_c802e, sub_c8039, sub_c8042, sub_c804b, sub_c8053          ; 8000: 2e 80 39... ..9
    dw sub_c805c, sub_c8060, sub_c8067, sub_c806c, sub_c8072          ; 800a: 5c 80 60... \.`
    dw sub_c8077, sub_c807b, sub_c807f, sub_c8082, sub_c8085          ; 8014: 77 80 7b... w.{
    dw sub_c8089, sub_c808c, sub_c808f, sub_c8097, sub_c809e          ; 801e: 89 80 8c... ...
    dw sub_c80a4, sub_c80ab, sub_c80b1                                ; 8028: a4 80 ab... ...

sub_c802e:
    ; Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F')
    and $0f                                                           ; 802e: e6 0f       ..
    cp $0a                                                            ; 8030: fe 0a       ..
    jr c,c8036                                                        ; 8032: 38 02       8.
    add a,7                                                           ; 8034: c6 07       ..
c8036:
    add a,$30                                                         ; 8036: c6 30       .0
    ret                                                               ; 8038: c9          .

sub_c8039:
    ; Convert A (0 to 15) to a hex digit ('0' to '9', 'a' to 'f')
    cp $0a                                                            ; 8039: fe 0a       ..
    jr c,c803f                                                        ; 803b: 38 02       8.
    add a,$27                                                         ; 803d: c6 27       .'
c803f:
    add a,$30                                                         ; 803f: c6 30       .0
    ret                                                               ; 8041: c9          .

sub_c8042:
    ; Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F')
    and $0f                                                           ; 8042: e6 0f       ..
    add a,$90                                                         ; 8044: c6 90       ..
    daa                                                               ; 8046: 27          '
    adc a,$40                                                         ; 8047: ce 40       .@
    daa                                                               ; 8049: 27          '
    ret                                                               ; 804a: c9          .

sub_c804b:
    ; Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F')
    or $f0                                                            ; 804b: f6 f0       ..
    daa                                                               ; 804d: 27          '
    add a,$a0                                                         ; 804e: c6 a0       ..
    adc a,$40                                                         ; 8050: ce 40       .@
    ret                                                               ; 8052: c9          .

sub_c8053:
    cp $0a                                                            ; 8053: fe 0a       ..
    jr c,c8059                                                        ; 8055: 38 02       8.
    add a,6                                                           ; 8057: c6 06       ..
c8059:
    add a,$30                                                         ; 8059: c6 30       .0
    ret                                                               ; 805b: c9          .

sub_c805c:
    ; Set A to $ff if bit 7 of B is set, otherwise 0
    ld a,b                                                            ; 805c: 78          x
    rla                                                               ; 805d: 17          .
    sbc a,a                                                           ; 805e: 9f          .
    ret                                                               ; 805f: c9          .

sub_c8060:
    ; Set A to 2 if B < 3, otherwise 0
    ld a,b                                                            ; 8060: 78          x
    cp 3                                                              ; 8061: fe 03       ..
    sbc a,a                                                           ; 8063: 9f          .
    and 2                                                             ; 8064: e6 02       ..
    ret                                                               ; 8066: c9          .

sub_c8067:
    ; Set A to $ff if D > 7, otherwise 0
    ld a,7                                                            ; 8067: 3e 07       >.
    cp d                                                              ; 8069: ba          .
    sbc a,a                                                           ; 806a: 9f          .
    ret                                                               ; 806b: c9          .

sub_c806c:
    rr b                                                              ; 806c: cb 18       ..
    ; Set A to $0f if bit 0 of B was set, otherwise 0
    sbc a,a                                                           ; 806e: 9f          .
    and $0f                                                           ; 806f: e6 0f       ..
    ret                                                               ; 8071: c9          .

sub_c8072:
    ; Sign-extend E into DE
    ld a,e                                                            ; 8072: 7b          {
    rla                                                               ; 8073: 17          .
    sbc a,a                                                           ; 8074: 9f          .
    ld d,a                                                            ; 8075: 57          W
    ret                                                               ; 8076: c9          .

sub_c8077:
    ; Set A to $ff if bit 1 of A is set, otherwise 0
    rra                                                               ; 8077: 1f          .
    rra                                                               ; 8078: 1f          .
    sbc a,a                                                           ; 8079: 9f          .
    ret                                                               ; 807a: c9          .

sub_c807b:
    ; Set A to $ff if A >= $1d, otherwise 0
    add a,$e3                                                         ; 807b: c6 e3       ..
    sbc a,a                                                           ; 807d: 9f          .
    ret                                                               ; 807e: c9          .

sub_c807f:
    ; Set A to 0 if the carry is set, otherwise 1
    sbc a,a                                                           ; 807f: 9f          .
    inc a                                                             ; 8080: 3c          <
    ret                                                               ; 8081: c9          .

sub_c8082:
    ; Negate A
    cpl                                                               ; 8082: 2f          /
    inc a                                                             ; 8083: 3c          <
    ret                                                               ; 8084: c9          .

sub_c8085:
    ; Set A to 9 - A
    cpl                                                               ; 8085: 2f          /
    add a,$0a                                                         ; 8086: c6 0a       ..
    ret                                                               ; 8088: c9          .

sub_c8089:
    ; Set A to -B
    xor a                                                             ; 8089: af          .
    sub b                                                             ; 808a: 90          .
    ret                                                               ; 808b: c9          .

sub_c808c:
    and a                                                             ; 808c: a7          .
    sbc a,a                                                           ; 808d: 9f          .
    ret                                                               ; 808e: c9          .

sub_c808f:
    ; Set A to the absolute value of B
    ld a,b                                                            ; 808f: 78          x
    and a                                                             ; 8090: a7          .
    jp p,return_1                                                     ; 8091: f2 96 80    ...
    neg                                                               ; 8094: ed 44       .D
return_1:
    ret                                                               ; 8096: c9          .

sub_c8097:
    ; Set A to its absolute value
    bit 7,a                                                           ; 8097: cb 7f       ..
    jr z,return_2                                                     ; 8099: 28 02       (.
    cpl                                                               ; 809b: 2f          /
    inc a                                                             ; 809c: 3c          <
return_2:
    ret                                                               ; 809d: c9          .

sub_c809e:
    ; Set A to its absolute value, less 1 if it's negative
    rlca                                                              ; 809e: 07          .
    rrca                                                              ; 809f: 0f          .
    jr nc,return_3                                                    ; 80a0: 30 01       0.
    cpl                                                               ; 80a2: 2f          /
return_3:
    ret                                                               ; 80a3: c9          .

sub_c80a4:
    ; Set A to the difference between B and C
    ld a,b                                                            ; 80a4: 78          x
    sub c                                                             ; 80a5: 91          .
    jr nc,return_4                                                    ; 80a6: 30 02       0.
    neg                                                               ; 80a8: ed 44       .D
return_4:
    ret                                                               ; 80aa: c9          .

sub_c80ab:
    ; Set A to the difference between A and $0a, less 1 if the first is smaller
    sub $0a                                                           ; 80ab: d6 0a       ..
    jr nc,return_5                                                    ; 80ad: 30 01       0.
    cpl                                                               ; 80af: 2f          /
return_5:
    ret                                                               ; 80b0: c9          .

sub_c80b1:
    sub c                                                             ; 80b1: 91          .
    jr nc,return_6                                                    ; 80b2: 30 03       0.
    neg                                                               ; 80b4: ed 44       .D
    ld b,a                                                            ; 80b6: 47          G
return_6:
    ret                                                               ; 80b7: c9          .

pydis_end:

    assert (sub_c802e) == $802e
    assert (sub_c8039) == $8039
    assert (sub_c8042) == $8042
    assert (sub_c804b) == $804b
    assert (sub_c8053) == $8053
    assert (sub_c805c) == $805c
    assert (sub_c8060) == $8060
    assert (sub_c8067) == $8067
    assert (sub_c806c) == $806c
    assert (sub_c8072) == $8072
    assert (sub_c8077) == $8077
    assert (sub_c807b) == $807b
    assert (sub_c807f) == $807f
    assert (sub_c8082) == $8082
    assert (sub_c8085) == $8085
    assert (sub_c8089) == $8089
    assert (sub_c808c) == $808c
    assert (sub_c808f) == $808f
    assert (sub_c8097) == $8097
    assert (sub_c809e) == $809e
    assert (sub_c80a4) == $80a4
    assert (sub_c80ab) == $80ab
    assert (sub_c80b1) == $80b1

; Automatically generated labels:
;     c8036
;     c803f
;     c8059
;     return_1
;     return_2
;     return_3
;     return_4
;     return_5
;     return_6
;     sub_c802e
;     sub_c8039
;     sub_c8042
;     sub_c804b
;     sub_c8053
;     sub_c805c
;     sub_c8060
;     sub_c8067
;     sub_c806c
;     sub_c8072
;     sub_c8077
;     sub_c807b
;     sub_c807f
;     sub_c8082
;     sub_c8085
;     sub_c8089
;     sub_c808c
;     sub_c808f
;     sub_c8097
;     sub_c809e
;     sub_c80a4
;     sub_c80ab
;     sub_c80b1

; Stats:
;
;     Total size (Code + Data) = 184 bytes
;     Code                     = 138 bytes (75%)
;     Data                     = 46 bytes (25%)
;
;     Number of instructions   = 100
;     Number of data bytes     = 0 bytes
;     Number of data words     = 46 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

