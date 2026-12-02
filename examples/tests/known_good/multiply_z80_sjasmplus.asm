; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
table   equ $9000

    org $8000

pydis_start:
start:
    dw sub_c8012, sub_c8019, sub_c8024, sub_c8029, sub_c8030          ; 8000: 12 80 19... ...
    dw sub_c8039, sub_c8040, sub_c8045, sub_c804e                     ; 800a: 39 80 40... 9.@

sub_c8012:
    ; Multiply HL by 10
    ld d,h                                                            ; 8012: 54          T
    ld e,l                                                            ; 8013: 5d          ]
    add hl,hl                                                         ; 8014: 29          )
    add hl,hl                                                         ; 8015: 29          )
    add hl,de                                                         ; 8016: 19          .
    add hl,hl                                                         ; 8017: 29          )
    ret                                                               ; 8018: c9          .

sub_c8019:
    ; Set HL to A * 8 + table
    ld l,a                                                            ; 8019: 6f          o
    ld h,0                                                            ; 801a: 26 00       &.
    add hl,hl                                                         ; 801c: 29          )
    add hl,hl                                                         ; 801d: 29          )
    add hl,hl                                                         ; 801e: 29          )
    ld de,table                                                       ; 801f: 11 00 90    ...
    add hl,de                                                         ; 8022: 19          .
    ret                                                               ; 8023: c9          .

sub_c8024:
    ; Multiply A by 5
    ld b,a                                                            ; 8024: 47          G
    add a,a                                                           ; 8025: 87          .
    add a,a                                                           ; 8026: 87          .
    add a,b                                                           ; 8027: 80          .
    ret                                                               ; 8028: c9          .

sub_c8029:
    ; Set A to C * 10
    ld a,c                                                            ; 8029: 79          y
    add a,a                                                           ; 802a: 87          .
    ld b,a                                                            ; 802b: 47          G
    add a,a                                                           ; 802c: 87          .
    add a,a                                                           ; 802d: 87          .
    add a,b                                                           ; 802e: 80          .
    ret                                                               ; 802f: c9          .

sub_c8030:
    ; Set HL to (B + 2) * 4 + DE
    ld l,b                                                            ; 8030: 68          h
    ld h,0                                                            ; 8031: 26 00       &.
    inc hl                                                            ; 8033: 23          #
    inc hl                                                            ; 8034: 23          #
    add hl,hl                                                         ; 8035: 29          )
    add hl,hl                                                         ; 8036: 29          )
    add hl,de                                                         ; 8037: 19          .
    ret                                                               ; 8038: c9          .

sub_c8039:
    ; Set DE to A * 4
    ld l,a                                                            ; 8039: 6f          o
    ld h,0                                                            ; 803a: 26 00       &.
    add hl,hl                                                         ; 803c: 29          )
    add hl,hl                                                         ; 803d: 29          )
    ex de,hl                                                          ; 803e: eb          .
    ret                                                               ; 803f: c9          .

sub_c8040:
    add hl,hl                                                         ; 8040: 29          )
    add hl,hl                                                         ; 8041: 29          )
    add hl,hl                                                         ; 8042: 29          )
    add hl,hl                                                         ; 8043: 29          )
    ret                                                               ; 8044: c9          .

sub_c8045:
    ; Multiply A by 10
    sla a                                                             ; 8045: cb 27       .'
    ld b,a                                                            ; 8047: 47          G
    sla a                                                             ; 8048: cb 27       .'
    sla a                                                             ; 804a: cb 27       .'
    add a,b                                                           ; 804c: 80          .
    ret                                                               ; 804d: c9          .

sub_c804e:
    ; Set HL to A * 5
    ld l,a                                                            ; 804e: 6f          o
    ld h,0                                                            ; 804f: 26 00       &.
    push de                                                           ; 8051: d5          .
    ld d,h                                                            ; 8052: 54          T
    ld e,l                                                            ; 8053: 5d          ]
    add hl,hl                                                         ; 8054: 29          )
    add hl,hl                                                         ; 8055: 29          )
    add hl,de                                                         ; 8056: 19          .
    pop de                                                            ; 8057: d1          .
    ret                                                               ; 8058: c9          .

pydis_end:

    assert (sub_c8012) == $8012
    assert (sub_c8019) == $8019
    assert (sub_c8024) == $8024
    assert (sub_c8029) == $8029
    assert (sub_c8030) == $8030
    assert (sub_c8039) == $8039
    assert (sub_c8040) == $8040
    assert (sub_c8045) == $8045
    assert (sub_c804e) == $804e
    assert (table) == $9000

; Automatically generated labels:
;     sub_c8012
;     sub_c8019
;     sub_c8024
;     sub_c8029
;     sub_c8030
;     sub_c8039
;     sub_c8040
;     sub_c8045
;     sub_c804e

; Stats:
;
;     Total size (Code + Data) = 89 bytes
;     Code                     = 71 bytes (80%)
;     Data                     = 18 bytes (20%)
;
;     Number of instructions   = 62
;     Number of data bytes     = 0 bytes
;     Number of data words     = 18 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

