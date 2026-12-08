; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Constants
C_WRITE     equ 2
C_WRITESTR  equ 9

; Memory locations
BDOS equ $05

    org $0100

pydis_start:
start:
    ld de,message                                                     ; 0100: 11 37 01    .7.
    ld c,C_WRITESTR                                                   ; 0103: 0e 09       ..
    call BDOS                                                         ; 0105: cd 05 00    ... ; Print "Hello, world!\r\n"
    call sub_c0118                                                    ; 0108: cd 18 01    ...
    ld hl,$014e                                                       ; 010b: 21 4e 01    !N.
    ; Print "Ready\r\n"
    call print_string                                                 ; 010e: cd 29 01    .).
    ld hl,$0156                                                       ; 0111: 21 56 01    !V.
    ; Print "Ding", $07 (bell)
    call print_string                                                 ; 0114: cd 29 01    .).
    ret                                                               ; 0117: c9          .

sub_c0118:
    ld hl,$0147                                                       ; 0118: 21 47 01    !G.
    ; Print "Line\r\n"
loop_c011b:
    ld a,(hl)                                                         ; 011b: 7e          ~
    or a                                                              ; 011c: b7          .
    ret z                                                             ; 011d: c8          .
    ld e,a                                                            ; 011e: 5f          _
    push hl                                                           ; 011f: e5          .
    ld c,C_WRITE                                                      ; 0120: 0e 02       ..
    call BDOS                                                         ; 0122: cd 05 00    ... ; Write the character in E to the console
    pop hl                                                            ; 0125: e1          .
    inc hl                                                            ; 0126: 23          #
    jr loop_c011b                                                     ; 0127: 18 f2       ..

print_string:
    ; On Entry:
    ;     HL is an input
    ; Print the string at HL, up to a 0
    ld a,(hl)                                                         ; 0129: 7e          ~
    or a                                                              ; 012a: b7          .
    ret z                                                             ; 012b: c8          .
    push hl                                                           ; 012c: e5          .
    ld e,a                                                            ; 012d: 5f          _
    ld c,C_WRITE                                                      ; 012e: 0e 02       ..
    call BDOS                                                         ; 0130: cd 05 00    ... ; Write the character in E to the console
    pop hl                                                            ; 0133: e1          .
    inc hl                                                            ; 0134: 23          #
    jr print_string                                                   ; 0135: 18 f2       ..

message:
    db "Hello, world!", $0d, $0a, "$"                                 ; 0137: 48 65 6c... Hel
line_text:
ready equ line_text+7
ding equ line_text+15
    db $4c, $69, $6e, $65, $0d, $0a, 0, $52, $65, $61, $64, $79, $0d  ; 0147: 4c 69 6e... Lin
    db $0a,   0, $44, $69, $6e, $67, 7,   0                           ; 0154: 0a 00 44... ..D
pydis_end:

    assert (message) == $0137

; Automatically generated labels:
;     loop_c011b
;     sub_c0118

; Stats:
;
;     Total size (Code + Data) = 92 bytes
;     Code                     = 55 bytes (60%)
;     Data                     = 37 bytes (40%)
;
;     Number of instructions   = 30
;     Number of data bytes     = 21 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 16 bytes
;     Number of strings        = 1

