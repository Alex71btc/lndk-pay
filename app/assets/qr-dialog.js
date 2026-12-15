(() => {
  function dismissOnBackdrop(dialog) {
    const outside = event => {
      if (event.target !== dialog) return false;
      const rect = dialog.getBoundingClientRect();
      return event.clientX < rect.left || event.clientX >= rect.right
        || event.clientY < rect.top || event.clientY >= rect.bottom;
    };
    let startedOutside = false;
    dialog.addEventListener('pointerdown', event => { startedOutside = outside(event); });
    dialog.addEventListener('click', event => {
      if (startedOutside && outside(event)) dialog.close();
      startedOutside = false;
    });
  }

  function bindTrigger(trigger, label, action) {
    if (!trigger) return;
    trigger.setAttribute('aria-haspopup', 'dialog');
    trigger.setAttribute('aria-label', label);
    trigger.title = label;
    if (trigger.tagName !== 'BUTTON') {
      trigger.setAttribute('role', 'button');
      trigger.tabIndex = 0;
      trigger.addEventListener('keydown', event => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          action();
        }
      });
    }
    trigger.addEventListener('click', action);
  }

  function open({image, value, trigger, copy, closeLabel, copyLabel}) {
    // Use the rendered image, including client-generated QR codes for secrets.
    const src = image?.src || (image?.toDataURL ? image.toDataURL() : '');
    if (!src || !value) return;
    const dialog = document.createElement('dialog');
    dialog.className = 'paymentQrDialog';
    dialog.setAttribute('aria-label', trigger.getAttribute('aria-label'));
    const picture = document.createElement('img');
    picture.src = src;
    picture.alt = '';
    const copyImage = document.createElement('button');
    copyImage.type = 'button';
    copyImage.className = 'paymentQrPicture';
    copyImage.setAttribute('aria-label', copyLabel);
    copyImage.append(picture);
    const copyValue = document.createElement('button');
    copyValue.type = 'button';
    copyValue.className = 'paymentQrValue';
    copyValue.textContent = value;
    copyValue.title = copyLabel;
    copyImage.onclick = copyValue.onclick = () => copy(value);
    const close = document.createElement('button');
    close.type = 'button';
    close.className = 'secondary paymentQrClose';
    close.textContent = closeLabel;
    close.autofocus = true;
    close.onclick = () => dialog.close();
    dialog.append(copyImage, copyValue, close);
    document.body.append(dialog);
    dismissOnBackdrop(dialog);
    dialog.addEventListener('close', () => {
      const toast = dialog.querySelector('[data-qr-toast]');
      if (toast) document.body.append(toast);
      dialog.remove();
      if (trigger.isConnected) trigger.focus({preventScroll:true});
    });
    dialog.showModal();
    return dialog;
  }

  window.QrDialog = {dismissOnBackdrop, bindTrigger, open};
})();
