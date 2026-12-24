# objdump -d -w output -> "address length rip target" per instruction.
/^ *[0-9a-f]+:\t/ {
    split($0, part, "\t")
    if (part[3] == "" || part[3] ~ /\(bad\)|^\.byte|^data16 data16|^rex|^addr32 *$/) next
    addr = part[1]; gsub(/[ :]/, "", addr)
    n = split(part[2], bytes, " ")
    rip = (part[3] ~ /\(%rip\)/) ? 1 : 0
    target = "0"
    text = part[3]
    sub(/^(bnd |notrack |cs |ds )+/, "", text)
    if (text ~ /^(j[a-z]+|call)q? +[0-9a-f]+( |$)/) { split(text, word, / +/); target = word[2] }
    print addr, n, rip, target
}
