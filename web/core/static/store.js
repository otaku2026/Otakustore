document.addEventListener("DOMContentLoaded", function () {
  document.querySelectorAll("[data-gallery-image]").forEach(function (thumbnail) {
    thumbnail.addEventListener("click", function () {
      var mainImage = document.getElementById("gallery-main-image");
      if (!mainImage) return;
      mainImage.src = thumbnail.dataset.galleryImage;
      document.querySelectorAll("[data-gallery-image]").forEach(function (item) {
        item.classList.toggle("selected", item === thumbnail);
      });
    });
  });

  document.querySelectorAll("[data-quantity-step]").forEach(function (button) {
    button.addEventListener("click", function () {
      var input = button.parentElement.querySelector('input[name="quantity"]');
      if (!input) return;
      var min = Number(input.min) || 1;
      var max = input.max ? Number(input.max) : Number.MAX_SAFE_INTEGER;
      var value = Number(input.value) || min;
      input.value = String(Math.min(max, Math.max(min, value + Number(button.dataset.quantityStep))));
    });
  });

  var priceSlider = document.getElementById("max-price");
  var priceOutput = document.getElementById("price-output");
  if (priceSlider && priceOutput) {
    priceSlider.addEventListener("input", function () {
      priceOutput.value = priceSlider.value;
      priceOutput.textContent = priceSlider.value;
    });
  }

  var copyButton = document.querySelector("[data-copy-order]");
  if (copyButton) {
    copyButton.addEventListener("click", function () {
      var orderReference = document.getElementById("order-reference");
      if (!orderReference || !navigator.clipboard) {
        copyButton.textContent = "No disponible";
        return;
      }
      navigator.clipboard.writeText(orderReference.textContent.trim()).then(function () {
        copyButton.textContent = "Copiado";
      }).catch(function () {
        copyButton.textContent = "No se pudo copiar";
      });
    });
  }
});
