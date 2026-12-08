import { publisher } from './authority.js';
import { receiver } from './receiver.js';
import { enforce, ExchangeError, number } from '../protocol/value.js';

const commands = Object.assign(Object.create(null), publisher, receiver);

function moment(value) {
  enforce(/^(0|[1-9][0-9]*)$/.test(value), 'usage', '整数参数应为十进制非负数');
  return number(Number(value), Number.MAX_SAFE_INTEGER, '命令参数');
}

function help() {
  const lines = Object.entries(commands).map(([action, descriptor]) =>
    '  ' + action + ' ' + descriptor.args.map(name => '<' + name + '>').join(' '));
  process.stdout.write('商谈密室\n用法：node bin/room.js <操作> ...\n' + lines.join('\n') + '\n');
}

try {
  const [name, ...args] = process.argv.slice(2);
  if (!name || name === '--help') help();
  else {
    const command = commands[name];
    enforce(command && command.args.length === args.length, 'usage', '操作或参数不符，请查看 --help');
    const value = command.run(args, moment);
    process.stdout.write(JSON.stringify(value) + '\n');
  }
} catch (error) {
  if (error instanceof ExchangeError) {
    process.stderr.write(JSON.stringify({ error: error.code, message: error.message }) + '\n');
    process.exitCode = 2;
  } else {
    const code = error.code || 'internal';
    process.stderr.write(JSON.stringify({ error: code, message: '本地文件或数据库操作失败' }) + '\n');
    process.exitCode = 1;
  }
}
