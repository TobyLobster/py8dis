; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
buffer  equ $9000
dest    equ $9100
dest2   equ $9200
l9300   equ $9300
l9302   equ $9302
l9304   equ $9304

    org $8000

pydis_start:
start:
    ld hl,source                                                      ; 8000: 21 a3 80    !..
    ld de,dest                                                        ; 8003: 11 00 91    ...
    ld bc,8                                                           ; 8006: 01 08 00    ...
    ; Copy 8 bytes of memory from source to dest
    ldir                                                              ; 8009: ed b0       ..
    ld hl,buffer                                                      ; 800b: 21 00 90    !..
    ld de,buffer+1                                                    ; 800e: 11 01 90    ...
    ld bc,$0f                                                         ; 8011: 01 0f 00    ...
    ld (hl),0                                                         ; 8014: 36 00       6.
    ; Clear 16 bytes of memory from buffer onwards
    ldir                                                              ; 8016: ed b0       ..
    ld hl,buffer                                                      ; 8018: 21 00 90    !..
    ld de,buffer+1                                                    ; 801b: 11 01 90    ...
    ld bc,$0f                                                         ; 801e: 01 0f 00    ...
    ld (hl),$ff                                                       ; 8021: 36 ff       6.
    ; Set 16 bytes of memory from buffer onwards to 255
    ldir                                                              ; 8023: ed b0       ..
    ld hl,source+7                                                    ; 8025: 21 aa 80    !..
    ld de,dest2+7                                                     ; 8028: 11 07 92    ...
    ld bc,8                                                           ; 802b: 01 08 00    ...
    ; Copy 8 bytes of memory from source to dest2, last byte first
    lddr                                                              ; 802e: ed b8       ..
    ld hl,table                                                       ; 8030: 21 ab 80    !..
    ld bc,$0a                                                         ; 8033: 01 0a 00    ...
    ld a,$5a                                                          ; 8036: 3e 5a       >Z
    ; Search 10 bytes from table for $5a
    cpir                                                              ; 8038: ed b1       ..
    ld bc,(l9300)                                                     ; 803a: ed 4b 00... .K.
    ld hl,source                                                      ; 803e: 21 a3 80    !..
    ld de,dest                                                        ; 8041: 11 00 91    ...
    ; Copy BC bytes of memory from source to dest
    ldir                                                              ; 8044: ed b0       ..
    ld hl,(l9302)                                                     ; 8046: 2a 02 93    *..
    ld de,(l9302)                                                     ; 8049: ed 5b 02... .[.
    ld bc,(l9300)                                                     ; 804d: ed 4b 00... .K.
    ldir                                                              ; 8051: ed b0       ..
    ld de,(l9302)                                                     ; 8053: ed 5b 02... .[.
    ld b,$0b                                                          ; 8057: 06 0b       ..
    ld a,$20                                                          ; 8059: 3e 20       >
    ; Set 11 bytes of memory from DE onwards to 32
loop_c805b:
    ld (de),a                                                         ; 805b: 12          .
    inc de                                                            ; 805c: 13          .
    djnz loop_c805b                                                   ; 805d: 10 fc       ..
    ld hl,source+3                                                    ; 805f: 21 a6 80    !..
    ld de,dest+3                                                      ; 8062: 11 03 91    ...
    ld b,4                                                            ; 8065: 06 04       ..
    ; Copy 4 bytes of memory from source to dest, last byte first
loop_c8067:
    ld a,(hl)                                                         ; 8067: 7e          ~
    ld (de),a                                                         ; 8068: 12          .
    dec hl                                                            ; 8069: 2b          +
    dec de                                                            ; 806a: 1b          .
    djnz loop_c8067                                                   ; 806b: 10 fa       ..
    ld hl,table                                                       ; 806d: 21 ab 80    !..
    ld a,(l9304)                                                      ; 8070: 3a 04 93    :..
    ld b,8                                                            ; 8073: 06 08       ..
    ; Search 8 bytes from table for A
loop_c8075:
    cp (hl)                                                           ; 8075: be          .
    jr z,c807b                                                        ; 8076: 28 03       (.
    inc hl                                                            ; 8078: 23          #
    djnz loop_c8075                                                   ; 8079: 10 fa       ..
c807b:
    ld hl,(l9302)                                                     ; 807b: 2a 02 93    *..
    ld de,(l9302)                                                     ; 807e: ed 5b 02... .[.
    ld b,5                                                            ; 8082: 06 05       ..
    ; Swap 5 bytes of memory at DE with those at HL
loop_c8084:
    ld a,(de)                                                         ; 8084: 1a          .
    ld c,(hl)                                                         ; 8085: 4e          N
    ld (hl),a                                                         ; 8086: 77          w
    ex de,hl                                                          ; 8087: eb          .
    ld (hl),c                                                         ; 8088: 71          q
    ex de,hl                                                          ; 8089: eb          .
    inc hl                                                            ; 808a: 23          #
    inc de                                                            ; 808b: 13          .
    djnz loop_c8084                                                   ; 808c: 10 f6       ..
    ld b,$32                                                          ; 808e: 06 32       .2
    ; Wait for 50 interrupts
loop_c8090:
    halt                                                              ; 8090: 76          v
    djnz loop_c8090                                                   ; 8091: 10 fd       ..
    ld b,$0a                                                          ; 8093: 06 0a       ..
    ; Wait for 125 cycles
loop_c8095:
    djnz loop_c8095                                                   ; 8095: 10 fe       ..
    ld a,(l9304)                                                      ; 8097: 3a 04 93    :..
    ld b,3                                                            ; 809a: 06 03       ..
loop_c809c:
    rlca                                                              ; 809c: 07          .
    djnz loop_c809c                                                   ; 809d: 10 fd       ..
    ld (l9304),a                                                      ; 809f: 32 04 93    2..
    ret                                                               ; 80a2: c9          .

source:
    db 1, 2, 3, 4, 5, 6, 7, 8                                         ; 80a3: 01 02 03... ...
table:
    db "ABCDEFGHIJ"                                                   ; 80ab: 41 42 43... ABC
pydis_end:

    assert (buffer) == $9000
    assert (buffer+1) == $9001
    assert (dest) == $9100
    assert (dest+3) == $9103
    assert (dest2+7) == $9207
    assert (source) == $80a3
    assert (source+3) == $80a6
    assert (source+7) == $80aa
    assert (table) == $80ab

; Automatically generated labels:
;     c807b
;     l9300
;     l9302
;     l9304
;     loop_c805b
;     loop_c8067
;     loop_c8075
;     loop_c8084
;     loop_c8090
;     loop_c8095
;     loop_c809c

; Stats:
;
;     Total size (Code + Data) = 181 bytes
;     Code                     = 163 bytes (90%)
;     Data                     = 18 bytes (10%)
;
;     Number of instructions   = 74
;     Number of data bytes     = 8 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 10 bytes
;     Number of strings        = 1

