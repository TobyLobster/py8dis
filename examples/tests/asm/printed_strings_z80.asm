; Text that ZX Spectrum code prints, shown as strings (December 2026), for
; printed_strings_z80 (see its control file): the messages that loops and
; calls print from the binary become strings, a line at a time, with their
; line endings and the byte that ends them.
; Assemble with:
; z88dk-z80asm -mz80 -b -o../orig/printed_strings_z80.orig printed_strings_z80.asm

pr_string = $203c
po_msg = $0c0a

    ORG $8000

start:
    ld hl,hello
    call print_zero
    call top_bit
    call rom_calls
    call with_at
    ld hl,good
    call print_zero
    ld hl,bye
    call print_zero
    ld hl,lines
    call print_zero
    ret

; 1, 5 and 6. Print the string at HL, up to a zero: "Hello\n" (with a
; zero after it); "Goodbye", with a label part way; and two lines
print_zero:
    ld a,(hl)
    and a
    ret z
    rst $10
    inc hl
    jr print_zero

; 2. Print "Done", the last character with bit 7 set
top_bit:
    ld hl,done
top_bit_loop:
    ld a,(hl)
    and $7f
    rst $10
    bit 7,(hl)
    inc hl
    jr z,top_bit_loop
    ret

; 3. PR-STRING ("World") and PO-MSG (message 1 of messages, "two")
rom_calls:
    ld de,world
    ld bc,5
    call pr_string
    ld de,messages
    ld a,1
    call po_msg
    ret

; 4. Print AT 10,5;"Score" (up to $FF), which stays as it is
with_at:
    ld hl,score
with_at_loop:
    ld a,(hl)
    cp $ff
    ret z
    rst $10
    inc hl
    jr with_at_loop

hello:
    db "Hello", 13, 0
done:
    db "Don", 'e' + $80
world:
    db "World"
messages:
    db $80, "on", 'e' + $80, "tw", 'o' + $80
score:
    db 22, 10, 5, "Score", $ff
good:
    db "Good"
bye:
    db "bye", 0
lines:
    db "Line one", 13, "Line two", 13, 0
