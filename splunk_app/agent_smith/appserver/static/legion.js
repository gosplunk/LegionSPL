/* App-view favicon only. Internal app identity and Splunk global assets stay intact. */
require(['splunkjs/mvc/simplexml/ready!'], function () {
  document.title = 'Legion — Local AI for Splunk';
  var wordmark = document.querySelector('.legion-native-wordmark');
  if (wordmark) {
    wordmark.src = '/static/app/agent_smith/wordmark.svg?v=light7';
  }
  var icon = document.querySelector('link[rel="icon"], link[rel="shortcut icon"]');
  if (!icon) {
    icon = document.createElement('link');
    icon.rel = 'icon';
    document.head.appendChild(icon);
  }
  icon.href = '/static/app/agent_smith/favicon.ico?v=light7';
  icon.type = 'image/x-icon';
});
