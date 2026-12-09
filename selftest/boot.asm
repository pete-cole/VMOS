; VMOS self-test guest: a 512-byte boot sector. Prints a banner, then increments a counter on screen forever.
; A running counter lets the host prove the guest is executing from the encrypted disk, and that it
; keeps running (not rebooting) after its RAM is frozen to the vault and resumed.
; Build: nasm -f bin boot.asm -o boot.bin
org 0x7c00
bits 16
start:
    cli
    xor ax, ax
    mov ds, ax
    mov ss, ax
    mov sp, 0x7c00
    sti
    mov ax, 0x0003          ; 80x25 text mode (also clears the screen)
    int 0x10
    mov si, msg
.print:
    lodsb
    test al, al
    jz .counter
    mov ah, 0x0e
    mov bx, 0x0007
    int 0x10
    jmp .print
.counter:
    mov ax, 0xb800
    mov es, ax
    xor ebx, ebx            ; 32-bit counter: does not wrap for days, so 'went backwards' reliably means 'rebooted'
.tick:
    inc ebx
    mov di, 4*160+28        ; row 4, right after the label
    mov cx, 8
    mov edx, ebx
.digit:
    rol edx, 4
    mov al, dl
    and al, 0x0f
    add al, '0'
    cmp al, '9'
    jbe .store
    add al, 7
.store:
    mov ah, 0x2f            ; white on green
    stosw
    loop .digit
    mov cx, 0xffff
.delay:
    loop .delay
    jmp .tick
msg db 'VMOS SELF-TEST OK', 13, 10, 13, 10, 'Running from your encrypted vault.', 13, 10, 13, 10, 'Live counter: ', 0
times 510-($-$$) db 0
dw 0xaa55
