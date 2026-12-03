; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

    org $8000

pydis_start:
start:
    dw sub_c8022, sub_c802d, sub_c8036, sub_c803f, sub_c8047          ; 8000: 22 80 2d... ".-
    dw sub_c8050, sub_c8054, sub_c805b, sub_c8060, sub_c8066          ; 800a: 50 80 54... P.T
    dw sub_c806b, sub_c806f, sub_c8073, sub_c8076, sub_c8079          ; 8014: 6b 80 6f... k.o
    dw sub_c807d, sub_c8080                                           ; 801e: 7d 80 80... }..

sub_c8022:
    ; Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F')
    and $0f                                                           ; 8022: e6 0f       ..
    cp $0a                                                            ; 8024: fe 0a       ..
    jr c,c802a                                                        ; 8026: 38 02       8.
    add a,7                                                           ; 8028: c6 07       ..
c802a:
    add a,$30                                                         ; 802a: c6 30       .0
    ret                                                               ; 802c: c9          .

sub_c802d:
    ; Convert A (0 to 15) to a hex digit ('0' to '9', 'a' to 'f')
    cp $0a                                                            ; 802d: fe 0a       ..
    jr c,c8033                                                        ; 802f: 38 02       8.
    add a,$27                                                         ; 8031: c6 27       .'
c8033:
    add a,$30                                                         ; 8033: c6 30       .0
    ret                                                               ; 8035: c9          .

sub_c8036:
    ; Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F')
    and $0f                                                           ; 8036: e6 0f       ..
    add a,$90                                                         ; 8038: c6 90       ..
    daa                                                               ; 803a: 27          '
    adc a,$40                                                         ; 803b: ce 40       .@
    daa                                                               ; 803d: 27          '
    ret                                                               ; 803e: c9          .

sub_c803f:
    ; Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F')
    or $f0                                                            ; 803f: f6 f0       ..
    daa                                                               ; 8041: 27          '
    add a,$a0                                                         ; 8042: c6 a0       ..
    adc a,$40                                                         ; 8044: ce 40       .@
    ret                                                               ; 8046: c9          .

sub_c8047:
    cp $0a                                                            ; 8047: fe 0a       ..
    jr c,c804d                                                        ; 8049: 38 02       8.
    add a,6                                                           ; 804b: c6 06       ..
c804d:
    add a,$30                                                         ; 804d: c6 30       .0
    ret                                                               ; 804f: c9          .

sub_c8050:
    ; Set A to $ff if bit 7 of B is set, otherwise 0
    ld a,b                                                            ; 8050: 78          x
    rla                                                               ; 8051: 17          .
    sbc a,a                                                           ; 8052: 9f          .
    ret                                                               ; 8053: c9          .

sub_c8054:
    ; Set A to 2 if B < 3, otherwise 0
    ld a,b                                                            ; 8054: 78          x
    cp 3                                                              ; 8055: fe 03       ..
    sbc a,a                                                           ; 8057: 9f          .
    and 2                                                             ; 8058: e6 02       ..
    ret                                                               ; 805a: c9          .

sub_c805b:
    ; Set A to $ff if D > 7, otherwise 0
    ld a,7                                                            ; 805b: 3e 07       >.
    cp d                                                              ; 805d: ba          .
    sbc a,a                                                           ; 805e: 9f          .
    ret                                                               ; 805f: c9          .

sub_c8060:
    rr b                                                              ; 8060: cb 18       ..
    ; Set A to $0f if bit 0 of B was set, otherwise 0
    sbc a,a                                                           ; 8062: 9f          .
    and $0f                                                           ; 8063: e6 0f       ..
    ret                                                               ; 8065: c9          .

sub_c8066:
    ; Sign-extend E into DE
    ld a,e                                                            ; 8066: 7b          {
    rla                                                               ; 8067: 17          .
    sbc a,a                                                           ; 8068: 9f          .
    ld d,a                                                            ; 8069: 57          W
    ret                                                               ; 806a: c9          .

sub_c806b:
    ; Set A to $ff if bit 1 of A is set, otherwise 0
    rra                                                               ; 806b: 1f          .
    rra                                                               ; 806c: 1f          .
    sbc a,a                                                           ; 806d: 9f          .
    ret                                                               ; 806e: c9          .

sub_c806f:
    ; Set A to $ff if A >= $1d, otherwise 0
    add a,$e3                                                         ; 806f: c6 e3       ..
    sbc a,a                                                           ; 8071: 9f          .
    ret                                                               ; 8072: c9          .

sub_c8073:
    ; Set A to 0 if the carry is set, otherwise 1
    sbc a,a                                                           ; 8073: 9f          .
    inc a                                                             ; 8074: 3c          <
    ret                                                               ; 8075: c9          .

sub_c8076:
    ; Negate A
    cpl                                                               ; 8076: 2f          /
    inc a                                                             ; 8077: 3c          <
    ret                                                               ; 8078: c9          .

sub_c8079:
    ; Set A to 9 - A
    cpl                                                               ; 8079: 2f          /
    add a,$0a                                                         ; 807a: c6 0a       ..
    ret                                                               ; 807c: c9          .

sub_c807d:
    ; Set A to -B
    xor a                                                             ; 807d: af          .
    sub b                                                             ; 807e: 90          .
    ret                                                               ; 807f: c9          .

sub_c8080:
    and a                                                             ; 8080: a7          .
    sbc a,a                                                           ; 8081: 9f          .
    ret                                                               ; 8082: c9          .

pydis_end:

    assert (sub_c8022) == $8022
    assert (sub_c802d) == $802d
    assert (sub_c8036) == $8036
    assert (sub_c803f) == $803f
    assert (sub_c8047) == $8047
    assert (sub_c8050) == $8050
    assert (sub_c8054) == $8054
    assert (sub_c805b) == $805b
    assert (sub_c8060) == $8060
    assert (sub_c8066) == $8066
    assert (sub_c806b) == $806b
    assert (sub_c806f) == $806f
    assert (sub_c8073) == $8073
    assert (sub_c8076) == $8076
    assert (sub_c8079) == $8079
    assert (sub_c807d) == $807d
    assert (sub_c8080) == $8080

; Automatically generated labels:
;     c802a
;     c8033
;     c804d
;     sub_c8022
;     sub_c802d
;     sub_c8036
;     sub_c803f
;     sub_c8047
;     sub_c8050
;     sub_c8054
;     sub_c805b
;     sub_c8060
;     sub_c8066
;     sub_c806b
;     sub_c806f
;     sub_c8073
;     sub_c8076
;     sub_c8079
;     sub_c807d
;     sub_c8080

; Stats:
;
;     Total size (Code + Data) = 131 bytes
;     Code                     = 97 bytes (74%)
;     Data                     = 34 bytes (26%)
;
;     Number of instructions   = 71
;     Number of data bytes     = 0 bytes
;     Number of data words     = 34 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

