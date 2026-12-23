param(
    [string]$Path = "sample.bin",
    [int]$SizeMB = 50
)

python -c "import os; open(r'$Path','wb').write(os.urandom($SizeMB*1024*1024))"
