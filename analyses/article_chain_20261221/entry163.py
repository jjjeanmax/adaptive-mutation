from score163 import *
def compare(root):
 totals=defaultdict(Counter)
 it=measurements()
 for i,run in enumerate(p.m.source(root)):
  refs=reference(run)
  for size in t.SIZES:
   k,n,batches,expected=next(it)
   check(k==i and n==size)
   idx=0
   for _,arms in batches:
    (issued,pub,_,arrival,_,_),events=arms[3]
    for j,row in enumerate(events):
     target=1<<refs[idx][3]
     control=arms[1][1][j][7]
     early=arms[2][1][j]
     a=early[10]==target and flags(arms[0][1][j],arms[1][1][j],early,2)['strict']
     b=row[10]==target and flags(arms[0][1][j],arms[1][1][j],row,3)['strict']
     cc=totals[str(n)]
     cc['both' if a and b else 'first_only' if a else 'concurrent_only' if b else 'neither']+=1
     cc['issued_before_arrival']+=int(issued<arrival)
     cc['start_before_control']+=int(row[1]<control)
     if expected[idx]==target:
      cc['issued_before_control']+=int(issued<control)
      cc['published_before_control']+=int(pub<control)
      cc['start_before_control_right']+=int(row[1]<control)
     if b:
      cc['publication_before' if pub<row[1] else 'publication_after' if pub>row[1] else 'publication_tie']+=1
     if row[10]==target and row[2]>=control:
      cc['late' if row[2]>control else 'tie']+=1
     idx+=1
   check(idx==len(refs))
 return totals
if __name__=='__main__':
 save('entry163',compare(Path(sys.argv[1])),sys.argv[2:])
