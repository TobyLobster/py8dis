; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
flag    equ $9000
timer   equ $9001
counter equ $9002

    org $8000

pydis_start:
start:
    call c8016                                                        ; 8000: cd 16 80    ...
    call sub_c801c                                                    ; 8003: cd 1c 80    ...
    call sub_c8026                                                    ; 8006: cd 26 80    .&.
    call c802f                                                        ; 8009: cd 2f 80    ./.
    call sub_c8036                                                    ; 800c: cd 36 80    .6.
    call sub_c803e                                                    ; 800f: cd 3e 80    .>.
    call c8046                                                        ; 8012: cd 46 80    .F.
    ret                                                               ; 8015: c9          .

; $8016 referenced 2 times by $8000, $8019
c8016:
    ; On Entry:
    ;     A and carry are inputs
    ; Wait until bit 0 of port $fb is set
    in a,($fb)                                                        ; 8016: db fb       ..
    rra                                                               ; 8018: 1f          .
    jr nc,c8016                                                       ; 8019: 30 fb       0.
    ret                                                               ; 801b: c9          .

; $801c referenced 1 time by $8003
sub_c801c:
    xor a                                                             ; 801c: af          .
    ; Wait until any of bits 0 to 4 of port $fe is clear
; $801d referenced 1 time by $8023
loop_c801d:
    in a,($fe)                                                        ; 801d: db fe       ..
    and $1f                                                           ; 801f: e6 1f       ..
    cp $1f                                                            ; 8021: fe 1f       ..
    jr z,loop_c801d                                                   ; 8023: 28 f8       (.
    ret                                                               ; 8025: c9          .

; $8026 referenced 1 time by $8006
sub_c8026:
    ; On Entry:
    ;     carry is an input
    ld bc,$7ffe                                                       ; 8026: 01 fe 7f    ...
    ; Wait until bit 0 of port $7ffe is clear
; $8029 referenced 1 time by $802c
loop_c8029:
    in a,(c)                                                          ; 8029: ed 78       .x
    rra                                                               ; 802b: 1f          .
    jr c,loop_c8029                                                   ; 802c: 38 fb       8.
    ret                                                               ; 802e: c9          .

; $802f referenced 2 times by $8009, $8033
c802f:
    ; Wait until flag isn't 0
    ld a,(flag)                                                       ; 802f: 3a 00 90    :..
    or a                                                              ; 8032: b7          .
    jr z,c802f                                                        ; 8033: 28 fa       (.
    ret                                                               ; 8035: c9          .

; $8036 referenced 1 time by $800c
sub_c8036:
    ld hl,$9000                                                       ; 8036: 21 00 90    !..
    ; Wait until bit 7 of flag is set
; $8039 referenced 1 time by $803b
loop_c8039:
    bit 7,(hl)                                                        ; 8039: cb 7e       .~
    jr z,loop_c8039                                                   ; 803b: 28 fc       (.
    ret                                                               ; 803d: c9          .

; $803e referenced 1 time by $800f
sub_c803e:
    ld hl,$9001                                                       ; 803e: 21 01 90    !..
    ld a,(hl)                                                         ; 8041: 7e          ~
    ; Wait until timer changes
; $8042 referenced 1 time by $8043
loop_c8042:
    cp (hl)                                                           ; 8042: be          .
    jr z,loop_c8042                                                   ; 8043: 28 fd       (.
    ret                                                               ; 8045: c9          .

; $8046 referenced 2 times by $8012, $804b
c8046:
    ; Wait until counter is $32 or more
    ld a,(counter)                                                    ; 8046: 3a 02 90    :..
    cp $32                                                            ; 8049: fe 32       .2
    jr c,c8046                                                        ; 804b: 38 f9       8.
    ret                                                               ; 804d: c9          .

pydis_end:


; Label references by decreasing frequency:
;     c8016:        2
;     c802f:        2
;     c8046:        2
;     counter:      1
;     flag:         1
;     loop_c801d:   1
;     loop_c8029:   1
;     loop_c8039:   1
;     loop_c8042:   1
;     sub_c801c:    1
;     sub_c8026:    1
;     sub_c8036:    1
;     sub_c803e:    1

; Automatically generated labels:
;     c8016
;     c802f
;     c8046
;     loop_c801d
;     loop_c8029
;     loop_c8039
;     loop_c8042
;     sub_c801c
;     sub_c8026
;     sub_c8036
;     sub_c803e

; Stats:
;
;     Total size (Code + Data) = 78 bytes
;     Code                     = 78 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 40
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

