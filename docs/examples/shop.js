// The sample program of the Hermes bytecode guide (docs/HERMES_BYTECODE.md).
// Built with the official compiler, hermes-compiler 0.17.0 (bytecode 96):
//   hermesc -O -emit-binary -out shop.hbc shop.js
var API = "https://api.example.invalid/v1";

function isMember(points) {
  return points >= 100;
}

function total(price, points) {
  if (isMember(points)) {
    return price * 0.9;
  }
  return price;
}

function receipt(name, price, points) {
  return "Thanks, " + name + ". Total: " + total(price, points);
}

print(receipt("Sam", 50, 20), API);
