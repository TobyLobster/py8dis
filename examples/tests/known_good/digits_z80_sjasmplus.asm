; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

    org $8000

pydis_start:
start:
    ld a,$7b                                                          ; 8000: 3e 7b       >{
    ; Print "123"
    call print_a_in_decimal                                           ; 8002: cd 1f 80    ...
    ld a,$4f                                                          ; 8005: 3e 4f       >O
    ; Print $4f as 2 hex digits
    call print_a_in_hex                                               ; 8007: cd 45 80    .E.
    ld hl,$80be                                                       ; 800a: 21 be 80    !..
    ld a,$a5                                                          ; 800d: 3e a5       >.
    ; Write $a5 as 2 hex digits at $80be
    call write_a_in_hex                                               ; 800f: cd 5a 80    .Z.
    ld hl,$04d2                                                       ; 8012: 21 d2 04    !..
    call print_hl_in_decimal                                          ; 8015: cd 70 80    .p.
    ld hl,$80c0                                                       ; 8018: 21 c0 80    !..
    ; Read a hex number from the text at $80c0 into DE, leaving HL at the character
    ; after it
    call read_hex_number                                              ; 801b: cd 9c 80    ...
    ret                                                               ; 801e: c9          .

print_a_in_decimal:
    ; On Entry:
    ;     A: $7b
    ; Print A in decimal
    ld b,0                                                            ; 801f: 06 00       ..
    ld c,$64                                                          ; 8021: 0e 64       .d
    ; Print "1"
    call sub_c802f                                                    ; 8023: cd 2f 80    ./.
    ld c,$0a                                                          ; 8026: 0e 0a       ..
    call sub_c802f                                                    ; 8028: cd 2f 80    ./.
    add a,$30                                                         ; 802b: c6 30       .0
    rst $10                                                           ; 802d: d7          .   ; Print a character
    ret                                                               ; 802e: c9          .

sub_c802f:
    ; On Entry:
    ;     A and BC are inputs
    ; Set A and E to A mod C
    ld d,$2f                                                          ; 802f: 16 2f       ./
loop_c8031:
    inc d                                                             ; 8031: 14          .
    sub c                                                             ; 8032: 91          .
    jr nc,loop_c8031                                                  ; 8033: 30 fc       0.
    add a,c                                                           ; 8035: 81          .
    ld e,a                                                            ; 8036: 5f          _
    ld a,d                                                            ; 8037: 7a          z
    cp $30                                                            ; 8038: fe 30       .0
    jr nz,c8040                                                       ; 803a: 20 04        .
    bit 0,b                                                           ; 803c: cb 40       .@
    jr z,c8043                                                        ; 803e: 28 03       (.
c8040:
    rst $10                                                           ; 8040: d7          .   ; Print a character
    ld b,1                                                            ; 8041: 06 01       ..
c8043:
    ld a,e                                                            ; 8043: 7b          {
    ret                                                               ; 8044: c9          .

print_a_in_hex:
    ; On Entry:
    ;     A: $4f
    ; Print A as 2 hex digits
    push af                                                           ; 8045: f5          .
    rrca                                                              ; 8046: 0f          .
    rrca                                                              ; 8047: 0f          .
    rrca                                                              ; 8048: 0f          .
    rrca                                                              ; 8049: 0f          .
    ; Print "4"
    call print_hex_digit                                              ; 804a: cd 4e 80    .N.
    pop af                                                            ; 804d: f1          .
print_hex_digit:
    ; On Entry:
    ;     A is an input
    ; Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F')
    ; Print the low 4 bits of A as a hex digit
    and $0f                                                           ; 804e: e6 0f       ..
    cp $0a                                                            ; 8050: fe 0a       ..
    jr c,c8056                                                        ; 8052: 38 02       8.
    add a,7                                                           ; 8054: c6 07       ..
c8056:
    add a,$30                                                         ; 8056: c6 30       .0
    rst $10                                                           ; 8058: d7          .   ; Print a character
    ret                                                               ; 8059: c9          .

write_a_in_hex:
    ; On Entry:
    ;     A: $a5
    ;     HL: $80be
    ; Write A as 2 hex digits at HL
    push af                                                           ; 805a: f5          .
    rrca                                                              ; 805b: 0f          .
    rrca                                                              ; 805c: 0f          .
    rrca                                                              ; 805d: 0f          .
    rrca                                                              ; 805e: 0f          .
    ; Write the low 4 bits of $5a as a hex digit at $80be
    call write_hex_digit                                              ; 805f: cd 63 80    .c.
    pop af                                                            ; 8062: f1          .
write_hex_digit:
    ; On Entry:
    ;     A and HL are inputs
    ; Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F')
    ; Write the low 4 bits of A as a hex digit at HL
    and $0f                                                           ; 8063: e6 0f       ..
    cp $0a                                                            ; 8065: fe 0a       ..
    jr c,c806b                                                        ; 8067: 38 02       8.
    add a,7                                                           ; 8069: c6 07       ..
c806b:
    add a,$30                                                         ; 806b: c6 30       .0
    ld (hl),a                                                         ; 806d: 77          w
    inc hl                                                            ; 806e: 23          #
    ret                                                               ; 806f: c9          .

print_hl_in_decimal:
    ; On Entry:
    ;     HL: $04d2
    ; Print HL in decimal (up to 9999)
    ld e,0                                                            ; 8070: 1e 00       ..
    ld bc,$fc18                                                       ; 8072: 01 18 fc    ...
    call sub_c8089                                                    ; 8075: cd 89 80    ...
    ld bc,$ff9c                                                       ; 8078: 01 9c ff    ...
    call sub_c8089                                                    ; 807b: cd 89 80    ...
    ld bc,$fff6                                                       ; 807e: 01 f6 ff    ...
    call sub_c8089                                                    ; 8081: cd 89 80    ...
    ld a,l                                                            ; 8084: 7d          }
    add a,$30                                                         ; 8085: c6 30       .0
    rst $10                                                           ; 8087: d7          .   ; Print a character
    ret                                                               ; 8088: c9          .

sub_c8089:
    ; On Entry:
    ;     BC: $fc18, $ff9c or $fff6
    ;     E and HL are inputs
    xor a                                                             ; 8089: af          .
loop_c808a:
    add hl,bc                                                         ; 808a: 09          .
    inc a                                                             ; 808b: 3c          <
    jr c,loop_c808a                                                   ; 808c: 38 fc       8.
    ; Subtract BC from HL
    sbc hl,bc                                                         ; 808e: ed 42       .B
    dec a                                                             ; 8090: 3d          =
    jr nz,c8096                                                       ; 8091: 20 03        .
    bit 0,e                                                           ; 8093: cb 43       .C
    ret z                                                             ; 8095: c8          .
c8096:
    add a,$30                                                         ; 8096: c6 30       .0
    rst $10                                                           ; 8098: d7          .   ; Print a character
    ld e,1                                                            ; 8099: 1e 01       ..
    ret                                                               ; 809b: c9          .

read_hex_number:
    ; On Entry:
    ;     HL: $80c0
    ; Read a hex number from the text at HL into DE, leaving HL at the character after
    ; it
    ld de,0                                                           ; 809c: 11 00 00    ...
loop_c809f:
    ld a,(hl)                                                         ; 809f: 7e          ~
    sub $30                                                           ; 80a0: d6 30       .0
    jr c,return_1                                                     ; 80a2: 38 19       8.
    cp $0a                                                            ; 80a4: fe 0a       ..
    jr c,c80b2                                                        ; 80a6: 38 0a       8.
    sub 7                                                             ; 80a8: d6 07       ..
    cp $0a                                                            ; 80aa: fe 0a       ..
    jr c,return_1                                                     ; 80ac: 38 0f       8.
    cp $10                                                            ; 80ae: fe 10       ..
    jr nc,return_1                                                    ; 80b0: 30 0b       0.
c80b2:
    ex de,hl                                                          ; 80b2: eb          .
    add hl,hl                                                         ; 80b3: 29          )
    add hl,hl                                                         ; 80b4: 29          )
    add hl,hl                                                         ; 80b5: 29          )
    add hl,hl                                                         ; 80b6: 29          )
    or l                                                              ; 80b7: b5          .
    ld l,a                                                            ; 80b8: 6f          o
    ex de,hl                                                          ; 80b9: eb          .
    inc hl                                                            ; 80ba: 23          #
    jr loop_c809f                                                     ; 80bb: 18 e2       ..

return_1:
    ret                                                               ; 80bd: c9          .

    db 0, 0                                                           ; 80be: 00 00       ..
    db "1F3"                                                          ; 80c0: 31 46 33    1F3
    db $0d                                                            ; 80c3: 0d          .
pydis_end:


; Automatically generated labels:
;     c8040
;     c8043
;     c8056
;     c806b
;     c8096
;     c80b2
;     loop_c8031
;     loop_c808a
;     loop_c809f
;     return_1
;     sub_c802f
;     sub_c8089

; Stats:
;
;     Total size (Code + Data) = 196 bytes
;     Code                     = 190 bytes (97%)
;     Data                     = 6 bytes (3%)
;
;     Number of instructions   = 110
;     Number of data bytes     = 3 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 3 bytes
;     Number of strings        = 1

