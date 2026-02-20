// Sample JS file with intentional issues for testing CodeSight action

var config = {};
var apiKey = "sk-test-12345678901234567890";

function renderHTML(userInput) {
    document.getElementById("output").innerHTML = userInput;
    console.log("Rendered:", userInput);
}

// TODO: add proper error handling
