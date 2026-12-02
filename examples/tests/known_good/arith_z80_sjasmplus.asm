; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
screen  equ $4000
counter equ $9000
ptr     equ $9002
src     equ $9004
dest    equ $9006
offset  equ $9008
total   equ $900a
amount  equ $900c

    org $8000

pydis_start:
start:
    dw sub_c8030, sub_c8035, sub_c803b, sub_c8043, sub_c8047          ; 8000: 30 80 35... 0.5
    dw sub_c804b, sub_c8052, sub_c8055, sub_c805c, sub_c8063          ; 800a: 4b 80 52... K.R
    dw sub_c8069, sub_c806d, sub_c8070, sub_c8078, sub_c8080          ; 8014: 69 80 6d... i.m
    dw sub_c808b, sub_c8098, sub_c80a0, sub_c80ac, sub_c80b8          ; 801e: 8b 80 98... ...
    dw sub_c80c5, sub_c80cf, sub_c80da, sub_c80e3                     ; 8028: c5 80 cf... ...

sub_c8030:
    ; Compare HL with DE (carry set if less, zero set if equal)
    and a                                                             ; 8030: a7          .
    sbc hl,de                                                         ; 8031: ed 52       .R
    add hl,de                                                         ; 8033: 19          .
    ret                                                               ; 8034: c9          .

sub_c8035:
    ; Compare HL with BC (carry set if less, zero set if equal)
    push hl                                                           ; 8035: e5          .
    or a                                                              ; 8036: b7          .
    sbc hl,bc                                                         ; 8037: ed 42       .B
    pop hl                                                            ; 8039: e1          .
    ret                                                               ; 803a: c9          .

sub_c803b:
    ld de,screen                                                      ; 803b: 11 00 40    ..@
    ; Compare HL with screen (carry set if less, zero set if equal)
    and a                                                             ; 803e: a7          .
    sbc hl,de                                                         ; 803f: ed 52       .R
    add hl,de                                                         ; 8041: 19          .
    ret                                                               ; 8042: c9          .

sub_c8043:
    ; Subtract DE from HL
    or a                                                              ; 8043: b7          .
    sbc hl,de                                                         ; 8044: ed 52       .R
    ret                                                               ; 8046: c9          .

sub_c8047:
    ; Subtract BC + 1 from HL
    scf                                                               ; 8047: 37          7
    sbc hl,bc                                                         ; 8048: ed 42       .B
    ret                                                               ; 804a: c9          .

sub_c804b:
    ld bc,5                                                           ; 804b: 01 05 00    ...
    ; Subtract 5 from HL
    and a                                                             ; 804e: a7          .
    sbc hl,bc                                                         ; 804f: ed 42       .B
    ret                                                               ; 8051: c9          .

sub_c8052:
    sbc hl,de                                                         ; 8052: ed 52       .R
    ret                                                               ; 8054: c9          .

sub_c8055:
    ld hl,$8000                                                       ; 8055: 21 00 80    !..
    ; Set HL to $8000 - DE
    and a                                                             ; 8058: a7          .
    sbc hl,de                                                         ; 8059: ed 52       .R
    ret                                                               ; 805b: c9          .

sub_c805c:
    ld hl,0                                                           ; 805c: 21 00 00    !..
    ; Set HL to -BC
    or a                                                              ; 805f: b7          .
    sbc hl,bc                                                         ; 8060: ed 42       .B
    ret                                                               ; 8062: c9          .

sub_c8063:
    ; Subtract BC from DE
    ex de,hl                                                          ; 8063: eb          .
    or a                                                              ; 8064: b7          .
    sbc hl,bc                                                         ; 8065: ed 42       .B
    ex de,hl                                                          ; 8067: eb          .
    ret                                                               ; 8068: c9          .

sub_c8069:
    and a                                                             ; 8069: a7          .
    ; Set HL to 0
    sbc hl,hl                                                         ; 806a: ed 62       .b
    ret                                                               ; 806c: c9          .

sub_c806d:
    ; Set HL to $ffff if the carry is set, otherwise 0
    sbc hl,hl                                                         ; 806d: ed 62       .b
    ret                                                               ; 806f: c9          .

sub_c8070:
    ; Increment counter (16 bits)
    ld hl,(counter)                                                   ; 8070: 2a 00 90    *..
    inc hl                                                            ; 8073: 23          #
    ld (counter),hl                                                   ; 8074: 22 00 90    "..
    ret                                                               ; 8077: c9          .

sub_c8078:
    ; Decrement counter (16 bits)
    ld hl,(counter)                                                   ; 8078: 2a 00 90    *..
    dec hl                                                            ; 807b: 2b          +
    ld (counter),hl                                                   ; 807c: 22 00 90    "..
    ret                                                               ; 807f: c9          .

sub_c8080:
    ; Add $28 to ptr (16 bits)
    ld hl,(ptr)                                                       ; 8080: 2a 02 90    *..
    ld de,$28                                                         ; 8083: 11 28 00    .(.
    add hl,de                                                         ; 8086: 19          .
    ld (ptr),hl                                                       ; 8087: 22 02 90    "..
    ret                                                               ; 808a: c9          .

sub_c808b:
    ; Subtract 8 from ptr (16 bits)
    ld hl,(ptr)                                                       ; 808b: 2a 02 90    *..
    ld bc,8                                                           ; 808e: 01 08 00    ...
    and a                                                             ; 8091: a7          .
    sbc hl,bc                                                         ; 8092: ed 42       .B
    ld (ptr),hl                                                       ; 8094: 22 02 90    "..
    ret                                                               ; 8097: c9          .

sub_c8098:
    ; Add DE to ptr (16 bits)
    ld hl,(ptr)                                                       ; 8098: 2a 02 90    *..
    add hl,de                                                         ; 809b: 19          .
    ld (ptr),hl                                                       ; 809c: 22 02 90    "..
    ret                                                               ; 809f: c9          .

sub_c80a0:
    ; Set dest to src + offset (16 bits)
    ld hl,(src)                                                       ; 80a0: 2a 04 90    *..
    ld de,(offset)                                                    ; 80a3: ed 5b 08... .[.
    add hl,de                                                         ; 80a7: 19          .
    ld (dest),hl                                                      ; 80a8: 22 06 90    "..
    ret                                                               ; 80ab: c9          .

sub_c80ac:
    ; Add amount to total (16 bits)
    ld hl,(total)                                                     ; 80ac: 2a 0a 90    *..
    ld de,(amount)                                                    ; 80af: ed 5b 0c... .[.
    add hl,de                                                         ; 80b3: 19          .
    ld (total),hl                                                     ; 80b4: 22 0a 90    "..
    ret                                                               ; 80b7: c9          .

sub_c80b8:
    ; Add 2 to ptr (16 bits)
    ld ix,(ptr)                                                       ; 80b8: dd 2a 02... .*.
    inc ix                                                            ; 80bc: dd 23       .#
    inc ix                                                            ; 80be: dd 23       .#
    ld (ptr),ix                                                       ; 80c0: dd 22 02... .".
    ret                                                               ; 80c4: c9          .

sub_c80c5:
    ; Increment ptr (16 bits)
    ld de,(ptr)                                                       ; 80c5: ed 5b 02... .[.
    inc de                                                            ; 80c9: 13          .
    ld (ptr),de                                                       ; 80ca: ed 53 02... .S.
    ret                                                               ; 80ce: c9          .

sub_c80cf:
    ; Subtract 8 from ptr (16 bits)
    ld hl,(ptr)                                                       ; 80cf: 2a 02 90    *..
    ld de,$fff8                                                       ; 80d2: 11 f8 ff    ...
    add hl,de                                                         ; 80d5: 19          .
    ld (ptr),hl                                                       ; 80d6: 22 02 90    "..
    ret                                                               ; 80d9: c9          .

sub_c80da:
    ld hl,(ptr)                                                       ; 80da: 2a 02 90    *..
    inc hl                                                            ; 80dd: 23          #
    ld (hl),a                                                         ; 80de: 77          w
    ld (ptr),hl                                                       ; 80df: 22 02 90    "..
    ret                                                               ; 80e2: c9          .

sub_c80e3:
    ; Increment ptr (16 bits)
    ld hl,(ptr)                                                       ; 80e3: 2a 02 90    *..
    ld a,(hl)                                                         ; 80e6: 7e          ~
    inc hl                                                            ; 80e7: 23          #
    ld (ptr),hl                                                       ; 80e8: 22 02 90    "..
    ret                                                               ; 80eb: c9          .

pydis_end:

    assert (screen) == $4000
    assert (sub_c8030) == $8030
    assert (sub_c8035) == $8035
    assert (sub_c803b) == $803b
    assert (sub_c8043) == $8043
    assert (sub_c8047) == $8047
    assert (sub_c804b) == $804b
    assert (sub_c8052) == $8052
    assert (sub_c8055) == $8055
    assert (sub_c805c) == $805c
    assert (sub_c8063) == $8063
    assert (sub_c8069) == $8069
    assert (sub_c806d) == $806d
    assert (sub_c8070) == $8070
    assert (sub_c8078) == $8078
    assert (sub_c8080) == $8080
    assert (sub_c808b) == $808b
    assert (sub_c8098) == $8098
    assert (sub_c80a0) == $80a0
    assert (sub_c80ac) == $80ac
    assert (sub_c80b8) == $80b8
    assert (sub_c80c5) == $80c5
    assert (sub_c80cf) == $80cf
    assert (sub_c80da) == $80da
    assert (sub_c80e3) == $80e3

; Automatically generated labels:
;     sub_c8030
;     sub_c8035
;     sub_c803b
;     sub_c8043
;     sub_c8047
;     sub_c804b
;     sub_c8052
;     sub_c8055
;     sub_c805c
;     sub_c8063
;     sub_c8069
;     sub_c806d
;     sub_c8070
;     sub_c8078
;     sub_c8080
;     sub_c808b
;     sub_c8098
;     sub_c80a0
;     sub_c80ac
;     sub_c80b8
;     sub_c80c5
;     sub_c80cf
;     sub_c80da
;     sub_c80e3

; Stats:
;
;     Total size (Code + Data) = 236 bytes
;     Code                     = 188 bytes (80%)
;     Data                     = 48 bytes (20%)
;
;     Number of instructions   = 101
;     Number of data bytes     = 0 bytes
;     Number of data words     = 48 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

