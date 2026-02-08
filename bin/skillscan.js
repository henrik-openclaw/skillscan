#!/usr/bin/env node

const { Command } = require('commander');
const program = new Command();
const child_process = require('child_process');
const fs = require('fs');
const path = require('path');

function findSkillFiles(dir) {
  let results = [];
  const list = fs.readdirSync(dir);
  list.forEach(function(file) {
    file = path.resolve(dir, file);
    const stat = fs.statSync(file);
    if (stat && stat.isDirectory()) {
      results = results.concat(findSkillFiles(file));
    } else if (path.basename(file).toUpperCase() === 'SKILL.MD') { // Case insensitive
      results.push(file);
    }
  });
  return results;
}

program
  .name('skillscan')
  .description('YARA-based scanner for ClawdHub SKILL.md files')
  .version('1.0.0')
  .argument('<target>', 'File or directory to scan')
  .action((target) => {
    const rulesPath = path.join(__dirname, '../rules.yar');
    let files = [];
    if (fs.lstatSync(target).isDirectory()) {
      files = findSkillFiles(target);
    } else {
      files = [target];
    }
    console.log(`Scanning ${files.length} SKILL.md files...`);
    let matchesCount = 0;
    files.forEach(file => {
      try {
        const output = child_process.execSync(`yara "${rulesPath}" "${file}"`).toString().trim();
        if (output) {
          console.log(`Matches in ${file}:`);
          console.log(output);
          matchesCount++;
        }
      } catch (err) {
        if (err.status !== 0) {
          // yara returns 0 even if no match, but error if issue
          console.error(`Error scanning ${file}: ${err.message}`);
        }
      }
    });
    console.log(`Scan complete. ${matchesCount} files with matches out of ${files.length}.`);
  });

program.parse();
