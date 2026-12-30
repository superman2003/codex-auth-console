import os
d = os.getcwd()
p = os.path.join(d, "nul")
os.remove("\\?\\" + p)
print("deleted")
