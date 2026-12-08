import { mkdir, copyFile } from 'node:fs/promises';
await mkdir('public', {recursive:true});
await copyFile('index.html', 'public/index.html');
console.log('Invitation page built. Only public/ and api/ are deployed.');
