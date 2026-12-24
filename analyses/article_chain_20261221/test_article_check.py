import io
import unittest
import zipfile

from article_check import W, citations, inspect, pairs, report


def doc(n=1,phrase=' '.join(chr(1072+i) for i in range(15)),name='draft.docx'):
    body = ['Аннотация [18]','Введение',phrase,'[1–2]','Литература',
            '[1] А.', '2. Б.', 'References', '[1] A.', 'Приложение', '[9]']
    xml = ''.join(f'<w:p><w:r><w:t>{s}</w:t></w:r></w:p>' for s in body)
    data = io.BytesIO()
    with zipfile.ZipFile(data,'w') as archive:
        archive.writestr('word/document.xml',f'<w:document xmlns:w="{W[1:-1]}">{xml}</w:document>')
    return inspect(n,name,data.getvalue())


class Precheck(unittest.TestCase):
    def test_numeric(self):
        self.assertEqual(citations(['[2, 4–6,\u00a08] [3—4] [0,1] [100;100] [0,25; 0,38]']),{2,3,4,5,6,8})
        with self.assertRaises(ValueError):
            citations(['[5–2]'])

    def test_limits(self):
        a = doc()
        self.assertEqual(a.cited,{1,2})
        self.assertEqual(a.entries,[1,2])
        self.assertFalse(a.marker)
        self.assertEqual(len(a.grams),1)
        self.assertEqual(pairs([a,doc(1),doc(2)]),[(1,3,1),(2,3,1)])

    def test_local(self):
        c = doc(2,'Использование ИИ. Слова для примера есть и здесь. По порядку проверим только основной текст документа.')
        self.assertTrue(c.marker)
        self.assertEqual(pairs([doc(),c]),[(1,2,0)])
        r = report([doc(),c])
        self.assertNotIn('Слова для примера',r)
        self.assertIn(c.digest,r)
        self.assertIn('0 из 1',r)

    def test_short(self):
        with self.assertRaises(ValueError):
            doc(1,'нет материала')
