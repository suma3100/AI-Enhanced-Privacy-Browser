const fs = require('fs');
const https = require('https');
const path = require('path');

const FILTER_LISTS = [
  {
    name: 'EasyPrivacy',
    url: 'https://easylist.to/easylist/easyprivacy.txt',
    fileName: 'easyprivacy.txt'
  },
  {
    name: 'EasyList',
    url: 'https://easylist.to/easylist/easylist.txt',
    fileName: 'easylist.txt'
  },
  {
    name: 'Disconnect Tracking Protection',
    url: 'https://raw.githubusercontent.com/disconnectme/disconnect-tracking-protection/master/services.json',
    fileName: 'disconnect-services.json'
  }
];

function downloadText(url) {
  return new Promise((resolve, reject) => {
    https
      .get(url, { headers: { 'User-Agent': 'AcademicPrivacyBrowser/1.0' } }, (response) => {
        if (response.statusCode >= 300 && response.statusCode < 400 && response.headers.location) {
          resolve(downloadText(response.headers.location));
          return;
        }

        if (response.statusCode !== 200) {
          reject(new Error(`HTTP ${response.statusCode} for ${url}`));
          return;
        }

        let body = '';
        response.setEncoding('utf8');
        response.on('data', (chunk) => {
          body += chunk;
        });
        response.on('end', () => resolve(body));
      })
      .on('error', reject);
  });
}

async function ensureFilterLists(cacheDir) {
  fs.mkdirSync(cacheDir, { recursive: true });

  const files = [];

  for (const list of FILTER_LISTS) {
    const filePath = path.join(cacheDir, list.fileName);

    if (!fs.existsSync(filePath)) {
      try {
        const content = await downloadText(list.url);
        fs.writeFileSync(filePath, content);
        console.log(`[filters] Downloaded ${list.name}`);
      } catch (error) {
        console.warn(`[filters] Could not download ${list.name}: ${error.message}`);
      }
    }

    if (fs.existsSync(filePath)) {
      files.push({ ...list, filePath });
    }
  }

  return files;
}

async function refreshFilterLists(cacheDir) {
  fs.mkdirSync(cacheDir, { recursive: true });

  for (const list of FILTER_LISTS) {
    try {
      const content = await downloadText(list.url);
      fs.writeFileSync(path.join(cacheDir, list.fileName), content);
      console.log(`[filters] Refreshed ${list.name}`);
    } catch (error) {
      console.warn(`[filters] Refresh failed for ${list.name}: ${error.message}`);
    }
  }

  return ensureFilterLists(cacheDir);
}

module.exports = {
  ensureFilterLists,
  refreshFilterLists
};
