from itertools import product

CONDITIONS=('clean','branch','lost_pointer','wrong_pointer','wrong_read',
            'silent','switch','approved','zero','false_order')


def cells():
    return [[kind,case,list(bits)] for kind,case,bits in
            product(range(1,6), CONDITIONS, product(range(2),repeat=4))]


def destination(case, part, index, bit):
    if case=='switch' and part==2:
        bit=1-bit
    # In "approved" the supplier keeps its initial destination while the
    # independent order is amended before part 2.
    if case=='zero' and part==1:
        return []
    if case=='branch' and bit:
        return [0,1]
    return [index ^ bit]
