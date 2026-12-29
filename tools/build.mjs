// Node.js 20+. The static site and local copy have no runtime dependencies.
import { readFileSync as read, writeFileSync as write, mkdirSync, existsSync, readdirSync } from 'node:fs';
import { randomBytes, createCipheriv, createHash, pbkdf2Sync } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
const root = fileURLToPath(new URL('../', import.meta.url));
const file=(...names)=>join(root,...names);
const guard=(ok,message)=>{if(!ok)throw Error(message)};
const get=path=>read(file(path),'utf8').replace(/\r\n/g,'\n');
const digest=text=>'sha256-'+createHash('sha256').update(text,'utf8').digest('base64');
const entry='private/Доступ.txt';
if(existsSync(file('.git'))){
 execFileSync('git',['check-ignore','-q',entry],{cwd:root});
 guard(!execFileSync('git',['ls-files','private'],{cwd:root}).length,'Private files must be excluded from Git');
}
mkdirSync(file('private'),{recursive:true});
mkdirSync(file('docs'),{recursive:true});
const allowed=['.nojekyll','index.html','robots.txt','404.html','_headers'];
guard(readdirSync(file('docs')).every(x=>allowed.includes(x)),'Unexpected file in docs/. Refusing to publish.');
if(!existsSync(file(entry))){
 guard(process.argv.includes('--init'),'The access file is missing. To generate new credentials explicitly use --init.');
 write(file(entry),'Логин: family\r\nПароль: '+randomBytes(18).toString('base64url')+'\r\n',{flag:'wx',mode:0o600});
}
const auth=get(entry);
const login=auth.match(/^Логин: (.+)$/m)?.[1]?.trim();
const pass=auth.match(/^Пароль: (.+)$/m)?.[1];
guard(login && pass && pass.length>=7 && pass.length<=256 && login.length<=120,'Check the two credential lines and use at least seven characters.');
const robot='noindex, nofollow, noarchive, nosnippet, noimageindex';
let html=get('source/index.html');
const oldScript=html.match(/<script>([\s\S]+?)<\/script>/)?.[1];
guard(oldScript && html.includes(digest(oldScript)) && html.includes('href="tree.ged"') && html.includes('href="tree.png"'),'Check tree scripts, links and CSP before packaging');
const newScript=oldScript+'\n'+String.raw`
document.getElementById('lock-archive').onclick=()=>location.reload();
window.addEventListener('pageshow', event=>{if(event.persisted)location.reload()});
`;
const treeHash=digest(newScript);
html=html.replace(oldScript,()=>newScript).replace(digest(oldScript),treeHash)
 .replace('noindex,nofollow',robot)
 .replace('<button id="print">Печать древа</button>','<button id="print">Печать древа</button><button id="lock-archive" title="Закрыть семейный архив">Выйти</button>')
 .replace('Куртеевы и Вострецовы · Семейный архив','Куртеевы и Вострецовы · Закрытый архив')
 .replace('</head>','<style>.ops{flex-wrap:wrap}#lock-archive{color:#fffdf6;background:#1a433c;border-color:#1a433c}@media(max-width:500px){.ops{gap:4px}.ops button{padding:6px 8px!important}}</style></head>');
guard(html.includes('id="lock-archive"'),'Missing lock button');
const page=Buffer.from(html), ged=read(file('source/tree.ged')), png=read(file('source/tree.png'));
const lengths=Buffer.alloc(8);
lengths.writeUInt32BE(page.length,0); lengths.writeUInt32BE(ged.length,4);
const salt=randomBytes(16), iv=randomBytes(12), iterations=600000;
const key=pbkdf2Sync(JSON.stringify([login,pass]),salt,iterations,32,'sha256');
const cipher=createCipheriv('aes-256-gcm',key,iv);
const encrypted=Buffer.concat([cipher.update(lengths),cipher.update(page),cipher.update(ged),cipher.update(png),cipher.final(),cipher.getAuthTag()]);
key.fill(0);
let shell=get('tools/door.html').replace('__IV__',iv.toString('base64')).replace('__SALT__',salt.toString('base64')).replace('__ITER__',String(iterations)).replace('__TREE_HASH__',treeHash);
shell=shell.replace('__DOOR_HASH__',digest(shell.match(/<script>([\s\S]+?)<\/script>/)[1])).replace('__PACKAGE__',encrypted.toString('base64'));
guard(!['Куртеев','Агафонов','Вострецов','1989 года','tree.json',pass].some(word=>shell.includes(word)),'Unexpected text in output');
// The browser validates the supplied pair with the authenticated decryption tag.
// The encrypted data and the tag for the static login are both embedded in the page.
const site={
 'index.html':shell,
 '404.html':'<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="robots" content="'+robot+'"><title>404</title><p>Страница недоступна.</p></html>',
 '.nojekyll':'',
 'robots.txt':'User-agent: *\nDisallow: /\n',
 '_headers':'/*\n  X-Robots-Tag: '+robot+'\n  Cache-Control: private, no-store\n  Referrer-Policy: no-referrer\n  X-Content-Type-Options: nosniff\n  X-Frame-Options: DENY\n'
};
for(const [name,value] of Object.entries(site))write(file('docs',name),value);
console.log('Готово. Исходные данные зашифрованы. В каталоге docs нет отдельных файлов PNG и GEDCOM.');
